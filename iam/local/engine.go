package local

import (
	"context"
	"encoding/json"
	"errors"
	"sort"
	"time"

	"golang.org/x/crypto/bcrypt"

	api "code.zhenbei.tech/unilibs/iam/api"
)

// Engine 是 local 模式的 Service 实现：所有状态经存储接口落库，令牌经
// SessionIssuer 签发。权限码在登录时解析并冻结（opaque）或验签时现解析（jwt）。
type Engine struct {
	cfg           Config
	identities    api.IdentityStore
	issuer        SessionIssuer
	roles         RoleAssignmentStore
	registry      *api.PermissionRegistry
	resolver      PermissionResolver
	loginThrottle LoginThrottleStore
	// ---- EIAM 扩展依赖（DESIGN-EIAM §4.1）：全部 nil = 内核模式，
	// 登录/验签路径与未扩展前逐字节等价 ----
	tenants api.TenantStore
	members api.MemberStore
	// pending 是挑战态一次性中间凭证存储（iam_pending_tokens）：租户选择门
	// 与 MFA 门共用（后者 2026-10 MFA 批次起接入，对齐 Kotlin 的
	// selection/mfa 挑战同表形态）。
	pending api.PendingTokenStore
	// roleScopes 是"角色 → 数据范围"存储（§2.3）；装配时登录冻结 DataScope。
	roleScopes api.RoleScopeStore
	// org 域独立装配（§4.1 Org *localiam.OrgStores）：OrgService 方法面 + 本地
	// OrgDataScopeResolver 的数据源。
	orgs       api.OrgStore
	orgMembers api.OrgMemberStore
	// tiers 是身份存储的可选分层读取通道（IdentityTierStore，构造期断言探测）；
	// 未实现时一律按空分层处理（多租户门不生效，内核语义）。
	tiers IdentityTierStore
	// identifiers 是多标识目录（§2.5）：装配时登录键解析启用第二级（标识表，
	// phone > email > 其余按注册序），Register/EnsureMember 支持同批挂标识。
	identifiers api.IdentifierStore
	// phoneCrypto 是手机号静态加密套件（2026-10 凭证批次）：NewEngine 尾部经
	// PhoneCryptoStore 能力接口注入身份/标识存储（phone 列与 phone 型标识值
	// v1: 密文 + HMAC 盲索引，等值查询走 idx 列）；nil = 全明文（现行为）。
	phoneCrypto *PhoneCrypto
	// machines/agents 是机器身份与 AIC 登记存储（§2.7/§4.1 成对装配）：
	// 激活 LoginMachine/机器会话 Verify 分流与 service-account/Agent 管理面。
	machines api.MachineStore
	agents   api.AgentIdentityStore
	// auditSink 是审计出口（2026-10 审计批次）：装配时 AuditService.RecordAudit
	// 委托落库（append-only，不改写事件字段）；未装配 → 501。
	auditSink api.AuditSink
	// piiRevealLogs 是 PII 揭示留痕存储（2026-10 审计批次）：装配时
	// PiiRevealService.RevealPii 激活（校权 + 留痕 + 回传）；未装配 → 501。
	piiRevealLogs api.PiiRevealLogStore
	// totp 是 local TOTP MFA 的密钥读写通道（2026-10 MFA 批次）：与 pending
	// 成对装配（WithMFA）才激活——登录类缝对 totp_enabled 账号下发一次性
	// MFA 挑战（复用 iam_pending_tokens），api.MFAService 自管理面在位；
	// 未装配 → MFA 面 501、登录无门（内核语义）。
	totp TotpStore
	now  func() time.Time
}

// Option 装配可选依赖。
type Option func(*Engine)

func WithRoles(r RoleAssignmentStore) Option { return func(e *Engine) { e.roles = r } }
func WithRegistry(r *api.PermissionRegistry) Option {
	return func(e *Engine) { e.registry = r }
}
func WithResolver(f PermissionResolver) Option { return func(e *Engine) { e.resolver = f } }
func WithClock(now func() time.Time) Option    { return func(e *Engine) { e.now = now } }

// WithTenants 装配租户扩展（EIAM 模式）：三件套全给才激活多租户门与
// SelectTenant；任一缺省 = 不装配（内核/CIAM 模式，既有行为不变）。
func WithTenants(t api.TenantStore, m api.MemberStore, p api.PendingTokenStore) Option {
	return func(e *Engine) { e.tenants = t; e.members = m; e.pending = p }
}

// WithIdentifiers 装配多标识目录（§2.5/§4.1）：装配时登录键解析启用第二级
// （主标识列第一级不变，未装配时与既有路径逐字节相同），Register/EnsureMember/
// LinkIdentifier 的多标识面激活；未装配时携带标识的请求 → 501（不静默丢弃）。
func WithIdentifiers(i api.IdentifierStore) Option {
	return func(e *Engine) { e.identifiers = i }
}

// WithPhoneCrypto 装配手机号静态加密（2026-10 凭证批次，对齐 Kotlin 等保 P1
// E 线）：默认 GORM store（身份/标识）经 PhoneCryptoStore 能力接口获得加密
// 通道——iam_identities.phone 与 iam_identifiers(type=phone).value 落
// AES-256-GCM 密文（v1: 前缀）+ HMAC-SHA256 盲索引同语句写入，phone 等值
// 查询（两级解析第二级/双向查重/Unlink）改走盲索引列；自备存储实现
// PhoneCryptoStore 即获得同一装配，未实现则本 Option 对其无效果。
// 未装配 = 明文落库（现行为，合规边界见 README）。存量明文行的幂等回填走
// RunPhoneCryptoBackfill（宿主 main 在启动 HTTP 前最早调用，迁移 0006 先行）。
func WithPhoneCrypto(pc *PhoneCrypto) Option {
	return func(e *Engine) {
		if pc == nil {
			return
		}
		e.phoneCrypto = pc
	}
}

// WithMachines 装配机器身份域（§2.7/§4.1 成对装配）：激活 service-account
// 管理面（Register/Rotate/SetStatus）、LoginMachine 与机器会话的 Verify 分流、
// AIC 登记面；未装配方法返回 501，机器令牌不可能被签发。
func WithMachines(m api.MachineStore, a api.AgentIdentityStore) Option {
	return func(e *Engine) { e.machines = m; e.agents = a }
}

// WithRoleScopes 装配"角色 → 数据范围"存储（§2.3/§4.1）：装配时登录对
// 租户会话冻结 Principal.DataScope；未装配恒空串（= all）。
func WithRoleScopes(s api.RoleScopeStore) Option {
	return func(e *Engine) { e.roleScopes = s }
}

// WithAuditSink 装配审计出口（2026-10 审计批次）：装配时 AuditService
// .RecordAudit 经出口落库（append-only；事件字段原样落库不改写）；未装配
// → 501（绝不静默降级）。默认实现 localiam.NewGormAuditSink(db)。
func WithAuditSink(s api.AuditSink) Option {
	return func(e *Engine) { e.auditSink = s }
}

// WithPiiRevealLogs 装配 PII 揭示留痕存储（2026-10 审计批次）：装配时
// PiiRevealService.RevealPii 激活（判权码 pii:phone-reveal → 留痕 → 回传
// 原值）；未装配 → 501（与「在位无权 403」语义分开）。
func WithPiiRevealLogs(s api.PiiRevealLogStore) Option {
	return func(e *Engine) { e.piiRevealLogs = s }
}

// OrgStores 是 org 域的存储对（§4.1：org 域独立装配，Deps.Org 通道）。
type OrgStores struct {
	Orgs    api.OrgStore
	Members api.OrgMemberStore
}

// WithOrgs 装配组织架构域（§4.1）：激活 Engine 的 api.OrgService 方法面；
// 未装配方法返回 501。res 为 nil 或字段缺省时按对应依赖缺席处理。
func WithOrgs(res *OrgStores) Option {
	return func(e *Engine) {
		if res == nil {
			return
		}
		e.orgs = res.Orgs
		e.orgMembers = res.Members
	}
}

// NewEngine 构造本地引擎。cfg 先经 normalized 补默认值；issuer 与 cfg.TokenMode
// 必须匹配（opaque ↔ OpaqueIssuer，jwt ↔ JWTIssuer），由工厂保证。
func NewEngine(cfg Config, identities api.IdentityStore, issuer SessionIssuer, opts ...Option) (*Engine, error) {
	cfg, err := cfg.Normalize()
	if err != nil {
		return nil, err
	}
	e := &Engine{cfg: cfg, identities: identities, issuer: issuer, now: time.Now}
	// 登录节流：配置开启（>0）且身份存储实现 LoginThrottleStore 才挂上；
	// 未实现或显式关闭（<0）时 loginThrottle 保持 nil，Login 里的钩子全部 no-op。
	if cfg.LoginMaxFailures > 0 {
		if ts, ok := identities.(LoginThrottleStore); ok {
			e.loginThrottle = ts
		}
	}
	// 分层读取通道：默认 GORM store 实现；自备存储未实现时 tiers 为 nil
	// （空分层语义，不构成装配错误）。
	if ts, ok := identities.(IdentityTierStore); ok {
		e.tiers = ts
	}
	for _, opt := range opts {
		opt(e)
	}
	// 手机号静态加密（2026-10 凭证批次）：opts 应用后统一注入存储（与 Option
	// 顺序无关——WithIdentifiers/WithPhoneCrypto 先后皆可），能力探测同
	// loginThrottle/tiers 先例；存储未实现 PhoneCryptoStore 时对其无效果。
	if e.phoneCrypto != nil {
		if s, ok := e.identities.(PhoneCryptoStore); ok {
			s.SetPhoneCrypto(e.phoneCrypto)
		}
		if s, ok := e.identifiers.(PhoneCryptoStore); ok {
			s.SetPhoneCrypto(e.phoneCrypto)
		}
	}
	return e, nil
}

// TokenMode 返回生效的令牌模式（opaque/jwt），供工厂与测试断言。
func (e *Engine) TokenMode() string { return e.cfg.TokenMode }

func (e *Engine) Register(ctx context.Context, req *api.RegisterRequest) (*api.Identity, error) {
	if req.Identifier == "" || len(req.Password) < e.cfg.PasswordMinLen {
		return nil, api.ErrBadRequest
	}
	// 多标识（§2.5）：携带 Identifiers 必须已装配 IdentifierStore（501 不静默
	// 丢弃，与 EnsureMember 同口径）；逐条格式校验 + 预检两键空间占用（他人
	// 已用 → 409；phone 型还须主标识列无人占用——Link 落库时仍会终检，并发
	// 竞态由 (type,value) 唯一索引兜底归一 409）。
	if len(req.Identifiers) > 0 && e.identifiers == nil {
		return nil, api.ErrNotImplemented
	}
	for _, ident := range req.Identifiers {
		if ident.Type == "" || ident.Value == "" {
			return nil, api.ErrBadRequest
		}
	}
	for _, ident := range req.Identifiers {
		if _, rerr := e.identifiers.Resolve(ctx, ident.Type, ident.Value); rerr == nil {
			return nil, api.ErrConflict
		} else if !errors.Is(rerr, api.ErrNotFound) {
			return nil, rerr
		}
		if ident.Type == api.IdentifierTypePhone {
			if _, perr := e.identities.GetByIdentifier(ctx, ident.Value); perr == nil {
				return nil, api.ErrConflict
			}
		}
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(req.Password), e.cfg.BcryptCost)
	if err != nil {
		return nil, err
	}
	rec := &api.Record{
		Identity: api.Identity{
			ID:          api.NewUUID(),
			Identifier:  req.Identifier,
			DisplayName: req.DisplayName,
			Email:       req.Email,
			Phone:       req.Phone,
			Avatar:      req.Avatar,
			Status:      api.StatusNormal,
			Attributes:  req.Attributes,
		},
		PasswordHash: string(hash),
	}
	if err := e.identities.Create(ctx, rec); err != nil {
		return nil, err
	}
	// 建档后同批挂载（phone 联动主标识列；同身份幂等）。挂载失败透传：身份
	// 已建但个别标识未挂（预检后被并发抢注）——调用方按 409 重试即可，不回滚
	// 身份行（Register 本就非事务面）。
	for _, ident := range req.Identifiers {
		if lerr := e.identifiers.Link(ctx, rec.ID, ident); lerr != nil {
			return nil, lerr
		}
	}
	out := rec.Identity
	return &out, nil
}

func (e *Engine) Count(ctx context.Context) (int64, error) {
	return e.identities.Count(ctx)
}

func (e *Engine) Login(ctx context.Context, req *api.LoginRequest) (*api.Session, error) {
	if req.Identifier == "" {
		return nil, api.ErrBadRequest
	}
	if e.lockedOut(ctx, req.Identifier) {
		return nil, api.ErrTooManyRequests
	}
	rec, err := e.resolveIdentity(ctx, req.Identifier)
	if err != nil {
		// 不泄露账号是否存在：未命中与密码错误同为 401。
		// 未命中不记失败：防撒网式撞库用随机标识灌计数表。
		return nil, api.ErrUnauthorized
	}
	if bcrypt.CompareHashAndPassword([]byte(rec.PasswordHash), []byte(req.Password)) != nil {
		e.recordLoginFailure(ctx, req.Identifier)
		return nil, api.ErrUnauthorized
	}
	if rec.Status != api.StatusNormal {
		return nil, api.ErrForbidden
	}
	sess, err := e.issueSession(ctx, rec, req.TenantCode)
	if err != nil {
		return nil, err
	}
	e.clearLoginFailures(ctx, req.Identifier)
	return sess, nil
}

// EIAM 分层码（DESIGN-EIAM §2.2 的 Tier 常量随 tier 批次进 api；多租户门只认
// enterprise/workspace 两层——platform/user 与空分层账号按定义无租户成员关系，
// 不做成员校验，签发空 TenantCode 会话，否则装配租户扩展就把内核账号全锁死）。
const (
	tierEnterprise = "enterprise"
	tierWorkspace  = "workspace"
	// selectionTokenTTL 是租户选择门一次性中间凭证的有效期（DESIGN-EIAM §4.2）。
	selectionTokenTTL = 5 * time.Minute
)

// issueSession 是 Login/ExchangeSession 的签发尾（DESIGN-EIAM §4.2 步骤 3/4）：
// 装配租户扩展且账号分层 ∈ {enterprise, workspace} 时过成员门（零活跃成员 403；
// hint 命中或唯一成员静默进入；多成员下发 PendingError{tenant_selection_required}），
// 其余账号签发空 TenantCode 会话（内核语义）。Tier 取身份行 backend_tier
// （空 = 不分层）；TenantCode/DataScope 随权限码一起冻结进会话载体。
func (e *Engine) issueSession(ctx context.Context, rec *api.Record, tenantHint string) (*api.Session, error) {
	return e.issueSessionTier(ctx, rec, tenantHint, "")
}

// issueSessionTier 是 issueSession 的 tier 化变体（LoginInTier 用）：门判定按
// 身份行 backend_tier（员工归属），会话 Tier 取端点隐含值（sessionTier 非空时
// 覆盖 backend_tier——tier 是会话属性，同一身份行可从不同端点登录持不同 tier
// 会话；空串回落 backend_tier，即 LoginInTier 不带 tier ≡ Login）。
func (e *Engine) issueSessionTier(ctx context.Context, rec *api.Record, tenantHint, sessionTier string) (*api.Session, error) {
	tenantCode, backend := "", ""
	if e.tenants != nil && e.members != nil {
		backend = e.backendTier(ctx, rec.ID)
		if backend == tierEnterprise || backend == tierWorkspace {
			code, perr, err := e.loginTenantGate(ctx, rec, tenantHint)
			if err != nil {
				return nil, err
			}
			if perr != nil {
				return nil, perr
			}
			tenantCode = code
		}
	}
	tier := sessionTier
	if tier == "" {
		tier = backend
	}
	// MFA 批次：登录类缝的签发尾统一过 MFA 门（totp_enabled 账号改发一次性
	// 挑战，见 issueSessionWithMFA——SwitchTenant 的显式钉死路径不经此门）。
	return e.issueSessionWithMFA(ctx, rec, tier, tenantCode)
}

// issueFrozenSession 冻结签发核心：解析权限码 + 带定值 Tier/TenantCode 进
// issuer（SelectTenant/SwitchTenant 的显式钉死路径不经成员门——目标租户
// 已由调用方校验在活跃成员集）。DataScope 冻结口径（§2.3）：仅租户会话
// （TenantCode 非空）冻结 Effective(角色集)，其余层级（平台/无租户会话）一律
// 空串（= all），行为与引入前一致。
func (e *Engine) issueFrozenSession(ctx context.Context, rec *api.Record, tier, tenantCode string) (*api.Session, error) {
	codes, err := e.resolvePermissions(ctx, rec)
	if err != nil {
		return nil, err // 权限事实源 fail-closed：不冻结空码集进会话
	}
	scope := ""
	if tenantCode != "" {
		scope = e.resolveDataScope(ctx, rec)
	}
	principal := &api.Principal{Identity: rec.Identity, PermissionCodes: codes,
		Tier: tier, TenantCode: tenantCode, DataScope: scope}
	token, exp, err := e.issuer.Issue(ctx, principal, e.now())
	if err != nil {
		return nil, err
	}
	return &api.Session{Token: token, ExpiresAt: exp, Principal: principal}, nil
}

// resolveDataScope 登录时聚合数据范围（§4.2 步骤 4）：RoleScopeStore 装配时
// 取 Effective(角色集)；未装配/角色存储缺席/出错 → 空串（= all，缺省兜底）。
func (e *Engine) resolveDataScope(ctx context.Context, rec *api.Record) string {
	if e.roleScopes == nil || e.roles == nil {
		return ""
	}
	names, err := e.roles.ListRoleNames(ctx, rec.ID)
	if err != nil {
		return ""
	}
	scope, err := e.roleScopes.Effective(ctx, names)
	if err != nil || scope == nil {
		return ""
	}
	return api.NormalizeDataScope(scope.Scope)
}

// loginTenantGate 多租户门的决策体（调用方已确认装配且分层命中）：
// 候选集 = 活跃成员关系 × 启用租户（ListActiveTenantRefs 语义）。hint 命中
// 候选集优先（偏好 hint 非强绑定，过期/错误 hint 被忽略不拒绝）；无 hint 时
// 唯一候选静默进入；多候选下发 PendingError（SelectionToken 一次性，TTL 5 分钟，
// payload 携带待选身份）。零活跃候选 → 403（无任何活跃成员关系，视同禁用）。
func (e *Engine) loginTenantGate(ctx context.Context, rec *api.Record, hint string) (string, *api.PendingError, error) {
	refs, err := e.members.ListActiveTenantRefs(ctx, rec.ID)
	if err != nil {
		return "", nil, err
	}
	if len(refs) == 0 {
		return "", nil, api.NewError(403, "iam: 无活跃成员关系")
	}
	if hint != "" {
		for _, r := range refs {
			if r.Code == hint {
				return hint, nil, nil
			}
		}
	}
	if len(refs) == 1 {
		return refs[0].Code, nil, nil
	}
	payload, err := json.Marshal(map[string]string{"identity_id": rec.ID,
		"issued_at": e.now().UTC().Format(time.RFC3339Nano)})
	if err != nil {
		return "", nil, err
	}
	token, err := e.pending.Issue(ctx, api.PendingKindTenantSelection, payload, selectionTokenTTL)
	if err != nil {
		return "", nil, err
	}
	return "", &api.PendingError{Code: 409, Kind: api.PendingTenantSelection,
		SelectionToken: token, AvailableTenants: refs}, nil
}

// backendTier 读身份行分层码；通道缺席或读失败按空分层（内核语义），不阻断登录。
func (e *Engine) backendTier(ctx context.Context, identityID string) string {
	if e.tiers == nil {
		return ""
	}
	tier, err := e.tiers.BackendTier(ctx, identityID)
	if err != nil {
		return ""
	}
	return tier
}

// resolveIdentity 登录键解析（DESIGN-EIAM §4.2 步骤 1，顺序全文唯一定死）：
// 主标识列为第一级（精确命中即用——未装配标识存储时与既有路径逐字节相同）；
// miss 且装配 IdentifierStore 时查标识表第二级（phone > email > 其余按注册序）。
// 两级皆 miss → 返回第一级原始错误（调用方按 ErrNotFound 归一 401/404，不泄露
// 存在性）。若数据被外部写坏（同值两键指向不同身份），主标识列胜出——Link 的
// 双向查重（§4.3）会拒绝制造这种状态。
func (e *Engine) resolveIdentity(ctx context.Context, identifier string) (*api.Record, error) {
	rec, err := e.identities.GetByIdentifier(ctx, identifier)
	if err == nil {
		return rec, nil
	}
	if e.identifiers == nil || !errors.Is(err, api.ErrNotFound) {
		return nil, err
	}
	id, rerr := e.identifiers.Resolve(ctx, "", identifier)
	if rerr != nil {
		return nil, err // 第二级 miss/失败按第一级原始错误透传
	}
	return e.identities.Get(ctx, id)
}

// lockedOut 登录节流判定：有效失败计数达上限即锁定（正确密码也 429）。
// 计数查询失败放行——节流是防护手段，可用性优先。节流未启用恒 false。
func (e *Engine) lockedOut(ctx context.Context, identifier string) bool {
	if e.loginThrottle == nil {
		return false
	}
	n, err := e.loginThrottle.CountLoginFailures(ctx, identifier, e.now(), e.cfg.LoginFailWindow)
	return err == nil && n >= int64(e.cfg.LoginMaxFailures)
}

// recordLoginFailure 密码比对失败后计数（尽力而为，落库失败静默忽略）。
func (e *Engine) recordLoginFailure(ctx context.Context, identifier string) {
	if e.loginThrottle == nil {
		return
	}
	_ = e.loginThrottle.RecordLoginFailure(ctx, identifier, e.now(), e.cfg.LoginFailWindow)
}

// clearLoginFailures 登录成功后清零（尽力而为，落库失败静默忽略）。
func (e *Engine) clearLoginFailures(ctx context.Context, identifier string) {
	if e.loginThrottle == nil {
		return
	}
	_ = e.loginThrottle.ClearLoginFailures(ctx, identifier)
}

// ExchangeSession 无密码签发会话：身份必须已存在且状态正常（语义见 api.Service）。
// 与 Login 的差别只在凭证来源——宿主已自验外部凭证，这里不做密码校验；
// 未命中返回 ErrNotFound（而非 Login 的 401：内部信任缝无需防枚举）。
func (e *Engine) ExchangeSession(ctx context.Context, identifier string) (*api.Session, error) {
	if identifier == "" {
		return nil, api.ErrBadRequest
	}
	rec, err := e.resolveIdentity(ctx, identifier)
	if err != nil {
		if errors.Is(err, api.ErrNotFound) {
			return nil, api.ErrNotFound
		}
		return nil, err
	}
	if rec.Status != api.StatusNormal {
		return nil, api.ErrForbidden
	}
	// 与 Login 同款多租户门（DESIGN-EIAM §4.2：ExchangeSession 同 Login 的 3/4
	// 分支），无 hint——兑换缝的调用方未表达租户偏好。
	return e.issueSession(ctx, rec, "")
}

// EnsureIdentity 外部身份静默建档（api.Service 契约的 get-or-create 信任缝）：
// 宿主自验外部凭证后服务端内部调用。命中既有身份 → 仅回填空缺字段；未命中 →
// 以空口令摘要创建（不经 Register：其强校验口令长度；Login 因 bcrypt 对空摘要
// 必败恒 401，该身份只能经本信任缝或既有会话进入）；并发建档撞唯一键 → 重取
// 一次转回填路径；其余存储错误透传。
func (e *Engine) EnsureIdentity(ctx context.Context, req *api.EnsureIdentityRequest) (*api.Identity, error) {
	if req == nil || req.Identifier == "" {
		return nil, api.ErrBadRequest
	}
	rec, err := e.identities.GetByIdentifier(ctx, req.Identifier)
	if err == nil {
		return e.backfillIdentity(ctx, rec, req)
	}
	if !errors.Is(err, api.ErrNotFound) {
		return nil, err
	}
	rec = &api.Record{
		Identity: api.Identity{
			ID:          api.NewUUID(),
			Identifier:  req.Identifier,
			DisplayName: req.DisplayName,
			Avatar:      req.Avatar,
			Status:      api.StatusNormal,
			Attributes:  req.Attributes,
		},
	}
	if cerr := e.identities.Create(ctx, rec); cerr != nil {
		if !errors.Is(cerr, api.ErrConflict) {
			return nil, cerr
		}
		// 并发建档撞唯一键：重取一次转回填路径。
		rec, err = e.identities.GetByIdentifier(ctx, req.Identifier)
		if err != nil {
			return nil, err
		}
		return e.backfillIdentity(ctx, rec, req)
	}
	out := rec.Identity
	return &out, nil
}

// backfillIdentity 只回填空缺：display_name/avatar 既有值为空且请求值非空才进
// Update 白名单；Attributes 键级合并只补缺失键。无空缺可补则直接返回（零写放大）。
func (e *Engine) backfillIdentity(ctx context.Context, rec *api.Record, req *api.EnsureIdentityRequest) (*api.Identity, error) {
	fields := map[string]any{}
	if req.DisplayName != "" && rec.DisplayName == "" {
		fields["display_name"] = req.DisplayName
	}
	if req.Avatar != "" && rec.Avatar == "" {
		fields["avatar"] = req.Avatar
	}
	if len(req.Attributes) > 0 {
		merged := map[string]any{}
		for k, v := range rec.Attributes {
			merged[k] = v
		}
		added := false
		for k, v := range req.Attributes {
			if _, exists := merged[k]; !exists {
				merged[k] = v
				added = true
			}
		}
		if added {
			fields["attributes"] = merged
		}
	}
	if len(fields) > 0 {
		if err := e.identities.Update(ctx, rec.ID, fields); err != nil {
			return nil, err
		}
		fresh, err := e.identities.Get(ctx, rec.ID)
		if err != nil {
			return nil, err
		}
		rec = fresh
	}
	out := rec.Identity
	return &out, nil
}

func (e *Engine) Verify(ctx context.Context, token string) (*api.Principal, error) {
	p, err := e.issuer.Resolve(ctx, token, e.now())
	if err != nil {
		return nil, err
	}
	// 机器会话分流（DESIGN-EIAM §4.5/§4.8）：ptype ∈ {machine, agent} 的令牌
	// subject 是 client_id（外部自然键），无 iam_identities 行、无成员关系执法
	// ——停用/退役执法按 machine 行状态即时断流（opaque 模式另有 retire 批量
	// 作废）。agent 是挂 active 登记行的升级变体，同走机器路径（分流判定必须
	// 与 LoginMachine 的升级签发同步扩值，否则 agent 会话漏到人类路径
	// identities.Get(client_id) → 404 → 401 全部断流）；空串/空 user 会话行为不变。
	switch p.PrincipalType {
	case api.PrincipalTypeMachine, api.PrincipalTypeAgent:
		return e.verifyMachine(ctx, p)
	}
	rec, err := e.identities.Get(ctx, p.ID)
	if err != nil {
		// 令牌有效但身份已删：视同未认证（opaque 会话在身份删除后应失效）。
		return nil, api.ErrUnauthorized
	}
	if rec.Status != api.StatusNormal {
		return nil, api.ErrForbidden
	}
	// 成员关系执法点（DESIGN-EIAM §4.2 Verify 行）：会话钉死租户且装配成员
	// 存储时，校验该成员关系仍 active——停用/移除的成员，既有会话在下次
	// Verify 被拒（本地投影的强制下线）。未装配 → 现状（仅身份状态校验）。
	if p.TenantCode != "" && e.members != nil {
		m, err := e.members.Get(ctx, p.ID, p.TenantCode)
		if errors.Is(err, api.ErrNotFound) {
			return nil, api.ErrForbidden
		}
		if err != nil {
			return nil, err
		}
		if m.Status != api.MemberStatusActive {
			return nil, api.ErrForbidden
		}
	}
	p.Identity = rec.Identity
	if p.PermissionCodes == nil {
		// jwt 模式令牌不带权限码，验签时现解析；opaque 已冻结在会话里。
		codes, err := e.resolvePermissions(ctx, rec)
		if err != nil {
			return nil, err // 事实源 fail-closed：不回填空集
		}
		p.PermissionCodes = codes
	}
	return p, nil
}

func (e *Engine) Logout(ctx context.Context, token string) error {
	return e.issuer.Revoke(ctx, token)
}

func (e *Engine) Get(ctx context.Context, identityID string) (*api.Identity, error) {
	rec, err := e.identities.Get(ctx, identityID)
	if err != nil {
		return nil, err
	}
	out := rec.Identity
	return &out, nil
}

func (e *Engine) GetByIdentifier(ctx context.Context, identifier string) (*api.Identity, error) {
	rec, err := e.identities.GetByIdentifier(ctx, identifier)
	if err != nil {
		return nil, err
	}
	out := rec.Identity
	return &out, nil
}

func (e *Engine) ListByIDs(ctx context.Context, identityIDs []string) ([]*api.Identity, error) {
	recs, err := e.identities.ListByIDs(ctx, identityIDs)
	if err != nil {
		return nil, err
	}
	out := make([]*api.Identity, 0, len(recs))
	for _, rec := range recs {
		identity := rec.Identity
		out = append(out, &identity)
	}
	return out, nil
}

func (e *Engine) UpdateProfile(ctx context.Context, identityID string, req *api.UpdateProfileRequest) (*api.Identity, error) {
	fields := map[string]any{}
	if req.DisplayName != nil {
		fields["display_name"] = *req.DisplayName
	}
	if req.Email != nil {
		fields["email"] = *req.Email
	}
	if req.Phone != nil {
		fields["phone"] = *req.Phone
	}
	if req.Avatar != nil {
		fields["avatar"] = *req.Avatar
	}
	if req.Attributes != nil {
		// Attributes 浅合并：先取既有扩展袋，再覆盖请求携带的键。
		rec, err := e.identities.Get(ctx, identityID)
		if err != nil {
			return nil, err
		}
		merged := map[string]any{}
		for k, v := range rec.Attributes {
			merged[k] = v
		}
		for k, v := range req.Attributes {
			merged[k] = v
		}
		fields["attributes"] = merged
	}
	if len(fields) == 0 {
		return e.Get(ctx, identityID)
	}
	if err := e.identities.Update(ctx, identityID, fields); err != nil {
		return nil, err
	}
	return e.Get(ctx, identityID)
}

func (e *Engine) ChangePassword(ctx context.Context, identityID string, req *api.ChangePasswordRequest) error {
	if len(req.NewPassword) < e.cfg.PasswordMinLen {
		return api.ErrBadRequest
	}
	rec, err := e.identities.Get(ctx, identityID)
	if err != nil {
		return err
	}
	if bcrypt.CompareHashAndPassword([]byte(rec.PasswordHash), []byte(req.OldPassword)) != nil {
		return api.ErrUnauthorized
	}
	return e.updatePasswordHash(ctx, identityID, req.NewPassword)
}

func (e *Engine) ResetPassword(ctx context.Context, identityID, newPassword string) error {
	if len(newPassword) < e.cfg.PasswordMinLen {
		return api.ErrBadRequest
	}
	return e.updatePasswordHash(ctx, identityID, newPassword)
}

func (e *Engine) updatePasswordHash(ctx context.Context, identityID, newPassword string) error {
	hash, err := bcrypt.GenerateFromPassword([]byte(newPassword), e.cfg.BcryptCost)
	if err != nil {
		return err
	}
	return e.identities.Update(ctx, identityID, map[string]any{"password_hash": string(hash)})
}

// AssignRoles 整体替换身份角色集（api.Service 契约），委托 RoleAssignmentStore。
// 引擎未装配角色存储（直接构造 Engine 未传 WithRoles）→ ErrNotImplemented：
// 角色治理是软依赖，缺席时明确 501 而非静默空操作。
func (e *Engine) AssignRoles(ctx context.Context, identityID string, roleNames []string) error {
	if e.roles == nil {
		return api.ErrNotImplemented
	}
	return e.roles.SetRoleNames(ctx, identityID, roleNames)
}

// ListRoleNames 返回身份当前持有的角色名（api.Service 契约）。
func (e *Engine) ListRoleNames(ctx context.Context, identityID string) ([]string, error) {
	if e.roles == nil {
		return nil, api.ErrNotImplemented
	}
	return e.roles.ListRoleNames(ctx, identityID)
}

// VerifyMFA 提交 MFA 动态码换真实会话（2026-10 MFA 批次在 local 落地：
// 挑战态复用 iam_pending_tokens，验码以账号行当前 totp_secret 为准，成功按
// 挑战冻结参数换发——语义与错误口径详见 local/mfa.go；未装配 → 501）。
// 远端模式的 MFA 门在服务端侧。

// SelectTenant 多租户选择登录（装配租户扩展后激活，DESIGN-EIAM §4.2；未装配
// 仍 501，既有契约注释预告的 roadmap 落地）：两条路径二选一——
//   - 免密路径：SelectionToken（登录门下发的一次性中间凭证，消费即焚——验证
//     对错都删）+ Identifier（强制携带，且解析结果必须与 token 背后的待选身份
//     一致，防一次性 token 被挪用到他人，与服务端侧 Identifier 强制对齐）；
//   - 密码重登路径：Identifier + Password（Login 同款凭证语义，含节流）。
//
// 目标 TenantCode 必须在该身份的活跃成员集（成员 active × 租户 enabled）；
// 签发目标租户会话（权限码重新冻结）。远端模式的对应实现由远端适配提供。
func (e *Engine) SelectTenant(ctx context.Context, req *api.SelectTenantRequest) (*api.Session, error) {
	if e.tenants == nil || e.members == nil || e.pending == nil {
		return nil, api.ErrNotImplemented
	}
	if req == nil || req.TenantCode == "" {
		return nil, api.ErrBadRequest
	}
	if req.SelectionToken == "" && (req.Identifier == "" || req.Password == "") {
		return nil, api.ErrBadRequest
	}
	var rec *api.Record
	if req.SelectionToken != "" {
		// 免密路径必须携带 Identifier（服务端强制同款）。
		if req.Identifier == "" {
			return nil, api.ErrBadRequest
		}
		// 消费即焚（验证对错都删，防重放枚举）：先烧 token——后续任何校验失败
		// 都不再留活口；不存在/已消费/已过期 → 401。
		kind, payload, err := e.pending.Consume(ctx, req.SelectionToken)
		if err != nil {
			return nil, api.ErrUnauthorized
		}
		r, err := e.resolveIdentity(ctx, req.Identifier)
		if err != nil {
			return nil, api.ErrUnauthorized // 不泄露存在性
		}
		var pend struct {
			IdentityID string `json:"identity_id"`
		}
		if kind != api.PendingKindTenantSelection ||
			json.Unmarshal(payload, &pend) != nil || pend.IdentityID != r.ID {
			return nil, api.ErrUnauthorized // token 损坏或被挪用到他人
		}
		rec = r
	} else {
		// 密码重登路径：Login 同款凭证校验（含节流三连）。
		if e.lockedOut(ctx, req.Identifier) {
			return nil, api.ErrTooManyRequests
		}
		r, err := e.resolveIdentity(ctx, req.Identifier)
		if err != nil {
			return nil, api.ErrUnauthorized
		}
		if bcrypt.CompareHashAndPassword([]byte(r.PasswordHash), []byte(req.Password)) != nil {
			e.recordLoginFailure(ctx, req.Identifier)
			return nil, api.ErrUnauthorized
		}
		e.clearLoginFailures(ctx, req.Identifier)
		rec = r
	}
	if rec.Status != api.StatusNormal {
		return nil, api.ErrForbidden
	}
	if err := e.requireActiveMember(ctx, rec.ID, req.TenantCode); err != nil {
		return nil, err
	}
	// 目标已校验在活跃成员集：显式钉死签发，不再经登录门——但 MFA 门仍收口
	//（选择态不得绕过二次验证，对齐 Kotlin「无论凭据来自密码、选择态还是
	// 企微扫码一律挑战」的语义）。
	return e.issueSessionWithMFA(ctx, rec, e.backendTier(ctx, rec.ID), req.TenantCode)
}

// requireActiveMember 校验目标租户在该身份的活跃成员集（成员 active × 租户
// enabled，候选集同款口径）→ 否则 403。
func (e *Engine) requireActiveMember(ctx context.Context, identityID, tenantCode string) error {
	refs, err := e.members.ListActiveTenantRefs(ctx, identityID)
	if err != nil {
		return err
	}
	for _, r := range refs {
		if r.Code == tenantCode {
			return nil
		}
	}
	return api.ErrForbidden
}

// resolvePermissions = 角色授权表（经注册表静态映射展开）∪ 宿主 Resolver，去重排序。
// 注册表与角色存储都不存在时返回空切片（合法空集 = 确无权限）。
// fail-closed（对齐 Kotlin PermissionSource 契约，词表 §5.1）：角色存储或宿主
// Resolver 不可达时上抛 ErrPermissionSourceUnavailable——「无法判定」不是
// 「无权限」，禁止返回空集冒充合法判定（否则 DB 抖动会冻结空码集进会话，
// 用户全 403 至重登且难定位）。
func (e *Engine) resolvePermissions(ctx context.Context, rec *api.Record) ([]string, error) {
	if e.roles == nil && e.resolver == nil {
		return []string{}, nil
	}
	var roleNames []string
	if e.roles != nil {
		names, err := e.roles.ListRoleNames(ctx, rec.ID)
		if err != nil {
			return nil, api.ErrPermissionSourceUnavailable
		}
		roleNames = names
	}
	var codes []string
	if e.registry != nil {
		codes = e.registry.CodesOf(roleNames)
	}
	if e.resolver != nil {
		extra, err := e.resolver(ctx, rec)
		if err != nil {
			return nil, api.ErrPermissionSourceUnavailable
		}
		codes = append(codes, extra...)
	}
	return dedupeStrings(codes), nil
}

func dedupeStrings(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}
