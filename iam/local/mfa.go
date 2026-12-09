package local

import (
	"context"
	"encoding/json"
	"time"

	api "code.zhenbei.tech/unilibs/iam/api"
)

// local TOTP MFA（2026-10 MFA 批次）：挑战态复用 iam_pending_tokens
//（api.PendingKindMFA），密钥落 iam_identities 的 totp_secret/totp_enabled
// 两列（迁移 0007）。行为逐字对齐 Kotlin LocalAuthnService 的
// verifyMfa/setupMfa/enableMfa/disableMfa/mfaStatus 与 IamLoginMfaStore
//（一次性 5 分钟挑战，验证对错都删）。

// mfaTokenTTL 是 MFA 挑战态一次性中间凭证的有效期（对齐 Kotlin
// IamLoginMfaStore 的 TTL_MINUTES=5；selectionTokenTTL 同值先例）。
const mfaTokenTTL = 5 * time.Minute

// TotpStore 是身份行 TOTP 密钥列（totp_secret/totp_enabled）的读写通道
// （能力接口，IdentityTierStore 惯例）：默认 GormIdentityStore 已实现；
// 自备身份存储的宿主实现本接口即可获得 MFA 装配（WithMFA 显式传入）。
type TotpStore interface {
	// GetTotp 返回身份行的 TOTP 密钥与启用开关；缺行 → ErrNotFound。
	GetTotp(ctx context.Context, identityID string) (secret string, enabled bool, err error)
	// GetTotpEnabled 只读启用开关（登录门的高频判定腿：不需要密钥）；
	// 缺行 → ErrNotFound。
	GetTotpEnabled(ctx context.Context, identityID string) (bool, error)
	// UpdateTotp 更新密钥/开关：nil 指针 = 该字段不动；secret 指向空串 =
	// 清除密钥（disable 语义）；缺行 → ErrNotFound。
	UpdateTotp(ctx context.Context, identityID string, secret *string, enabled *bool) error
}

// WithMFA 装配 local TOTP MFA（2026-10 MFA 批次）：激活登录类缝的 MFA 门
// （totp_enabled 账号登录时下发一次性挑战）与 api.MFAService 自管理面
// （Setup/Enable/Disable/Status）；未装配方法返回 501，登录路径与未扩展前
// 逐字节等价。成对装配（TotpStore + PendingTokenStore 同给才生效，缺一 =
// 不装配，对齐 WithMachines 先例）。
func WithMFA(t TotpStore, p api.PendingTokenStore) Option {
	return func(e *Engine) {
		if t == nil || p == nil {
			return
		}
		e.totp = t
		e.pending = p
	}
}

// mfaWired 判定 MFA 扩展是否装配（门与管理面共用）。
func (e *Engine) mfaWired() bool { return e.totp != nil && e.pending != nil }

// mfaPendingPayload 是 MFA 挑战态的冻结载荷：权限解析后「本应签发」的会话
// 参数（对齐 Kotlin PendingMfa 暂存 LoginUserContext——挑战在权限解析之后，
// 验证成功按冻结参数换发，不再二次解析）。identity_id 单独冗余：验证时回读
// 账号行核对当前 totp_secret（挑战期账号被停用/停 MFA 的竞态以 DB 为准）。
type mfaPendingPayload struct {
	IdentityID string `json:"identity_id"`
	Tier       string `json:"tier,omitempty"`
	TenantCode string `json:"tenant_code,omitempty"`
	DataScope  string `json:"data_scope,omitempty"`
	// PermissionCodes 不加 omitempty：空码集（合法 = 确无权限）必须以 [] 落
	// 载荷，还原为非 nil 空切片——nil 会误触 Verify 的 jwt 式现解析分支。
	PermissionCodes []string `json:"permission_codes"`
}

// issueSessionWithMFA 是登录类缝（Login/LoginInTier/ExchangeSession/
// SelectTenant）的签发尾（对齐 Kotlin issueSession「共同会话签发尾部」——
// 无论凭据来自密码、选择态还是外部兑换缝，一律先解析冻结再过门）：
// 账号 totp_enabled 且 MFA 已装配时，不发会话、改发一次性挑战
// （PendingError{401, mfa_required, MFAToken}），VerifyMFA 验码通过后按冻结
// 参数换发正式会话。未装配/未启用 → 直接签发（内核语义逐字节不变）。
// SwitchTenant（已认证会话内的切换，非登录缝）与 LoginMachine（机器主体无
// TOTP）不经本门。
func (e *Engine) issueSessionWithMFA(ctx context.Context, rec *api.Record, tier, tenantCode string) (*api.Session, error) {
	if !e.mfaWired() {
		return e.issueFrozenSession(ctx, rec, tier, tenantCode)
	}
	// 状态读失败 fail-closed 透传：不可判定时放行 = 对启用 MFA 的账号漏发挑战。
	enabled, err := e.totp.GetTotpEnabled(ctx, rec.ID)
	if err != nil {
		return nil, err
	}
	if !enabled {
		return e.issueFrozenSession(ctx, rec, tier, tenantCode)
	}
	codes, err := e.resolvePermissions(ctx, rec)
	if err != nil {
		return nil, err // 权限事实源 fail-closed：不冻结空码集进挑战载荷
	}
	scope := ""
	if tenantCode != "" {
		scope = e.resolveDataScope(ctx, rec)
	}
	payload, err := json.Marshal(mfaPendingPayload{
		IdentityID: rec.ID, Tier: tier, TenantCode: tenantCode,
		DataScope: scope, PermissionCodes: codes,
	})
	if err != nil {
		return nil, err
	}
	token, err := e.pending.Issue(ctx, api.PendingKindMFA, payload, mfaTokenTTL)
	if err != nil {
		return nil, err
	}
	return nil, &api.PendingError{Code: 401, Kind: api.PendingMFA, MFAToken: token}
}

// VerifyMFA 提交 MFA 动态码换真实会话（api.Service 契约；本次 MFA 批次在
// local 落地，替换既有恒 501 桩）。挑战 token 一次性（消费即焚，验证对错都
// 删，防重放枚举）；验码以账号行当前 totp_secret 为准（挑战期被停用/停 MFA
// 的竞态以 DB 为准）；成功按挑战冻结参数签发（权限码不二次解析）。全链路
// 错误口径对齐 Kotlin verifyMfa：unauthorized（401）。未装配 → 501。
func (e *Engine) VerifyMFA(ctx context.Context, mfaToken, code string) (*api.Session, error) {
	if !e.mfaWired() {
		return nil, api.ErrNotImplemented
	}
	if mfaToken == "" || code == "" {
		return nil, api.NewError(401, "iam: mfaToken 与动态码必填")
	}
	// 消费即焚：先烧 token——后续任何校验失败都不再留活口。
	kind, payload, err := e.pending.Consume(ctx, mfaToken)
	if err != nil {
		return nil, api.NewError(401, "iam: 挑战已过期，请重新登录")
	}
	var pend mfaPendingPayload
	if kind != api.PendingKindMFA || json.Unmarshal(payload, &pend) != nil || pend.IdentityID == "" {
		return nil, api.ErrUnauthorized // token 损坏或非 MFA 挑战
	}
	rec, err := e.identities.Get(ctx, pend.IdentityID)
	if err != nil {
		// 令牌有效但账号已删：视同挑战失效。
		return nil, api.NewError(401, "iam: 账号不可用，请重新登录")
	}
	if rec.Status != api.StatusNormal {
		return nil, api.NewError(401, "iam: 账号不可用，请重新登录")
	}
	secret, _, err := e.totp.GetTotp(ctx, rec.ID)
	if err != nil {
		return nil, err
	}
	var totp TotpService
	if !totp.Verify(secret, code, e.now()) {
		return nil, api.NewError(401, "iam: 动态码错误")
	}
	// 挑战冻结参数直接换发（不二次解析）；身份字段以当前行为准。空码集
	// 兜底非 nil（nil 会误触 Verify 的现解析分支，语义漂移）。
	codes := pend.PermissionCodes
	if codes == nil {
		codes = []string{}
	}
	principal := &api.Principal{Identity: rec.Identity,
		PermissionCodes: codes, Tier: pend.Tier,
		TenantCode: pend.TenantCode, DataScope: pend.DataScope}
	token, exp, err := e.issuer.Issue(ctx, principal, e.now())
	if err != nil {
		return nil, err
	}
	return &api.Session{Token: token, ExpiresAt: exp, Principal: principal}, nil
}

// ---- api.MFAService 自管理面（Setup/Enable/Disable/Status）----

// SetupMFA 发起 MFA 登记：生成密钥（暂存但未启用——enable 验码通过才生效，
// 防半启用状态被锁死），返回登记物料。未装配 → 501；身份不存在 → 404；
// 已启用 → 400（对齐 Kotlin「MFA 已启用，如需更换请先停用」）。
func (e *Engine) SetupMFA(ctx context.Context, identityID string) (*api.MFAEnrollment, error) {
	if !e.mfaWired() {
		return nil, api.ErrNotImplemented
	}
	_, enabled, err := e.totp.GetTotp(ctx, identityID)
	if err != nil {
		return nil, err // 缺行 → 404（存储契约归一）
	}
	if enabled {
		return nil, api.NewError(400, "iam: MFA 已启用，如需更换请先停用")
	}
	generated := (TotpService{}).GenerateSecret()
	if err := e.totp.UpdateTotp(ctx, identityID, &generated, nil); err != nil {
		return nil, err
	}
	rec, err := e.identities.Get(ctx, identityID)
	if err != nil {
		return nil, err
	}
	return &api.MFAEnrollment{Secret: generated,
		OtpauthURI: (TotpService{}).OtpauthURL(generated, rec.Identifier, e.cfg.MFAIssuer)}, nil
}

// EnableMFA 确认启用：以认证器动态码确认密钥在位后生效。未装配 → 501；
// 已启用 → 400；未 setup → 400；动态码不符 → 400（对齐 Kotlin 口径）。
func (e *Engine) EnableMFA(ctx context.Context, identityID, code string) error {
	if !e.mfaWired() {
		return api.ErrNotImplemented
	}
	secret, enabled, err := e.totp.GetTotp(ctx, identityID)
	if err != nil {
		return err
	}
	if enabled {
		return api.NewError(400, "iam: MFA 已启用")
	}
	if secret == "" {
		return api.NewError(400, "iam: 请先生成密钥（setup）")
	}
	if !(TotpService{}).Verify(secret, code, e.now()) {
		return api.NewError(400, "iam: 动态码错误，MFA 未启用")
	}
	on := true
	return e.totp.UpdateTotp(ctx, identityID, nil, &on)
}

// DisableMFA 解除 MFA（需动态码确认）：停用连密钥一起清（下次启用从干净
// setup 开始）。未装配 → 501；未启用 → 400；动态码不符 → 400。
func (e *Engine) DisableMFA(ctx context.Context, identityID, code string) error {
	if !e.mfaWired() {
		return api.ErrNotImplemented
	}
	secret, enabled, err := e.totp.GetTotp(ctx, identityID)
	if err != nil {
		return err
	}
	if !enabled {
		return api.NewError(400, "iam: MFA 未启用")
	}
	if !(TotpService{}).Verify(secret, code, e.now()) {
		return api.NewError(400, "iam: 动态码错误")
	}
	off, empty := false, ""
	return e.totp.UpdateTotp(ctx, identityID, &empty, &off)
}

// MFAStatus 返回身份的 MFA 启用状态（对齐 Kotlin mfaStatus）。未装配 → 501；
// 身份不存在 → 404。
func (e *Engine) MFAStatus(ctx context.Context, identityID string) (*api.MFAStatus, error) {
	if !e.mfaWired() {
		return nil, api.ErrNotImplemented
	}
	_, enabled, err := e.totp.GetTotp(ctx, identityID)
	if err != nil {
		return nil, err
	}
	return &api.MFAStatus{Enabled: enabled}, nil
}
