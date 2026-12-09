package local_test

// local TOTP MFA（2026-10 MFA 批次）测试：setup/enable/disable 自管理面 +
// 登录门（挑战态复用 iam_pending_tokens，消费即焚）+ VerifyMFA 换发会话。
// 行为逐字对齐 Kotlin LocalAuthnService（verifyMfa/setupMfa/enableMfa/
// disableMfa/mfaStatus）与 IamLoginMfaStore（一次性 5 分钟挑战）。

import (
	"context"
	"errors"
	"testing"
	"time"

	"gorm.io/gorm"

	api "code.zhenbei.tech/unilibs/iam/api"
	localiam "code.zhenbei.tech/unilibs/iam/local"
)

// mfaTestSecret 是固定 TOTP 密钥（RFC 6238 向量种子），配合钉死的引擎时钟
// （T=59）使动态码恒为 "287082"——全链路用例确定性执行，不依赖真实时间。
const (
	mfaTestSecret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	mfaTestCode   = "287082"
	mfaWrongCode  = "000000"
)

var mfaFrozen = time.Unix(59, 0).UTC()

// newMFAEngine 构造装配了 MFA（TotpStore + PendingTokenStore 成对）的引擎；
// extraOpts 追加租户三件套等（租户 × MFA 组合用例）。时钟钉死在 T=59（故
// TokenTTL 取百年——会话过期时刻相对钉死时钟计算，取真实短 TTL 会「签发即
// 过期」）。
func newMFAEngine(t *testing.T, extraOpts ...localiam.Option) (api.Service, *localiam.GormIdentityStore, *gorm.DB) {
	t.Helper()
	db := newEIAMDB(t)
	ids := localiam.NewGormIdentityStore(db)
	pending := localiam.NewGormPendingTokenStore(db)
	cfg, err := localiam.Config{TokenTTL: 100 * 365 * 24 * time.Hour}.Normalize()
	if err != nil {
		t.Fatalf("normalize config: %v", err)
	}
	opts := append([]localiam.Option{
		localiam.WithMFA(ids, pending),
		localiam.WithClock(func() time.Time { return mfaFrozen }),
	}, extraOpts...)
	engine, err := localiam.NewEngine(cfg, ids,
		localiam.NewOpaqueIssuer(localiam.NewGormSessionStore(db), cfg.TokenTTL, false), opts...)
	if err != nil {
		t.Fatalf("new engine: %v", err)
	}
	return engine, ids, db
}

// enrollMFA 注册账号并直写固定密钥 + 启用开关（绕过 setup/enable 面，供门用例
// 的前置状态）。
func enrollMFA(t *testing.T, svc api.Service, ids *localiam.GormIdentityStore, ctx context.Context, identifier string) *api.Identity {
	t.Helper()
	id, err := svc.Register(ctx, &api.RegisterRequest{Identifier: identifier, Password: "pass123"})
	if err != nil {
		t.Fatalf("register %s: %v", identifier, err)
	}
	secret, enabled := mfaTestSecret, true
	if err := ids.UpdateTotp(ctx, id.ID, &secret, &enabled); err != nil {
		t.Fatalf("enable totp: %v", err)
	}
	return id
}

// pendingMFALogin 登录并断言返回 MFA 挑战（一次性 MFAToken）。
func pendingMFALogin(t *testing.T, svc api.Service, ctx context.Context, identifier string) *api.PendingError {
	t.Helper()
	_, err := svc.Login(ctx, &api.LoginRequest{Identifier: identifier, Password: "pass123"})
	var pending *api.PendingError
	if !errors.As(err, &pending) || pending.Kind != api.PendingMFA || pending.MFAToken == "" {
		t.Fatalf("login = %v, want PendingError{%s} 携带 mfa_token", err, api.PendingMFA)
	}
	if api.StatusCode(err) != 401 {
		t.Fatalf("pending login code = %d, want 401", api.StatusCode(err))
	}
	return pending
}

// ---- 零值不装配：MFA 面 501，登录路径零改动 ----

func TestMFAZeroValueStaysKernel(t *testing.T) {
	ctx := context.Background()
	svc, _ := newEngine(t, newDB(t), localiam.Config{TokenTTL: time.Hour})
	// 未装配（无 WithMFA）：VerifyMFA 恒 501（既有桩语义不变），扩展面方法 501。
	if _, err := svc.VerifyMFA(ctx, "any-token", "123456"); api.StatusCode(err) != 501 {
		t.Fatalf("unassembled VerifyMFA = %v, want 501", err)
	}
	m := svc.(api.MFAService)
	if _, err := m.SetupMFA(ctx, "any-id"); api.StatusCode(err) != 501 {
		t.Fatalf("unassembled SetupMFA = %v, want 501", err)
	}
	if err := m.EnableMFA(ctx, "any-id", "123456"); api.StatusCode(err) != 501 {
		t.Fatalf("unassembled EnableMFA = %v, want 501", err)
	}
	if err := m.DisableMFA(ctx, "any-id", "123456"); api.StatusCode(err) != 501 {
		t.Fatalf("unassembled DisableMFA = %v, want 501", err)
	}
	if _, err := m.MFAStatus(ctx, "any-id"); api.StatusCode(err) != 501 {
		t.Fatalf("unassembled MFAStatus = %v, want 501", err)
	}
	// 登录路径零改动：直写启用开关对未装配引擎无效果（无门，正常签发）。
	id, err := svc.Register(ctx, &api.RegisterRequest{Identifier: "alice", Password: "pass123"})
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	if _, err := svc.Login(ctx, &api.LoginRequest{Identifier: "alice", Password: "pass123"}); err != nil {
		t.Fatalf("login without MFA wiring: %v", err)
	}
	_ = id
}

// ---- 自管理面：setup/enable/disable/status（对齐 Kotlin 口径）----

func TestMFASetupEnableDisableLifecycle(t *testing.T) {
	ctx := context.Background()
	svc, ids, _ := newMFAEngine(t)
	m := svc.(api.MFAService)
	id, err := svc.Register(ctx, &api.RegisterRequest{Identifier: "alice", Password: "pass123"})
	if err != nil {
		t.Fatalf("register: %v", err)
	}

	// 初始状态：未启用。
	if st, err := m.MFAStatus(ctx, id.ID); err != nil || st.Enabled {
		t.Fatalf("initial status = %+v err=%v, want disabled", st, err)
	}

	// setup：暂存密钥但不启用（防半启用状态被锁死）。
	enroll, err := m.SetupMFA(ctx, id.ID)
	if err != nil {
		t.Fatalf("setup: %v", err)
	}
	if len(enroll.Secret) != 32 || enroll.OtpauthURI == "" {
		t.Fatalf("enrollment = %+v, want 32-char secret + otpauth uri", enroll)
	}
	if st, _ := m.MFAStatus(ctx, id.ID); st.Enabled {
		t.Fatal("setup 后已启用（密钥只暂存，enable 验码通过才生效）")
	}
	if sess, err := svc.Login(ctx, &api.LoginRequest{Identifier: "alice", Password: "pass123"}); err != nil || sess.Token == "" {
		t.Fatalf("setup 未启用期间登录 = %v err=%v, want 正常会话", sess.Token, err)
	}

	// enable：错码 400「动态码错误，MFA 未启用」；正码启用。
	if err := m.EnableMFA(ctx, id.ID, mfaWrongCode); api.StatusCode(err) != 400 {
		t.Fatalf("enable wrong code = %v, want 400", err)
	}
	if err := m.EnableMFA(ctx, id.ID, totpCode(t, enroll.Secret)); err != nil {
		t.Fatalf("enable: %v", err)
	}
	if st, _ := m.MFAStatus(ctx, id.ID); !st.Enabled {
		t.Fatal("enable 后状态未置位")
	}

	// 已启用：再 setup 400（换密钥须先停用）、再 enable 400。
	if _, err := m.SetupMFA(ctx, id.ID); api.StatusCode(err) != 400 {
		t.Fatalf("setup when enabled = %v, want 400", err)
	}
	if err := m.EnableMFA(ctx, id.ID, totpCode(t, enroll.Secret)); api.StatusCode(err) != 400 {
		t.Fatalf("enable when enabled = %v, want 400", err)
	}

	// disable：错码 400；正码停用并连密钥一起清（下次从干净 setup 开始）。
	if err := m.DisableMFA(ctx, id.ID, mfaWrongCode); api.StatusCode(err) != 400 {
		t.Fatalf("disable wrong code = %v, want 400", err)
	}
	if err := m.DisableMFA(ctx, id.ID, totpCode(t, enroll.Secret)); err != nil {
		t.Fatalf("disable: %v", err)
	}
	if st, _ := m.MFAStatus(ctx, id.ID); st.Enabled {
		t.Fatal("disable 后状态未复位")
	}
	if secret, enabled, err := ids.GetTotp(ctx, id.ID); err != nil || enabled || secret != "" {
		t.Fatalf("after disable totp = (%q,%v,%v), want 清密钥+关开关", secret, enabled, err)
	}
	// 停用后登录不再过门。
	if _, err := svc.Login(ctx, &api.LoginRequest{Identifier: "alice", Password: "pass123"}); err != nil {
		t.Fatalf("login after disable: %v", err)
	}
}

// totpCode 计算给定密钥在钉死时刻的动态码。
func totpCode(t *testing.T, secret string) string {
	t.Helper()
	var totp localiam.TotpService
	return totp.CurrentCode(secret, mfaFrozen)
}

// TestMFAEnableWithoutSetup：未 setup 直接 enable → 400「请先生成密钥」。
func TestMFAEnableWithoutSetup(t *testing.T) {
	ctx := context.Background()
	svc, _, _ := newMFAEngine(t)
	m := svc.(api.MFAService)
	id, _ := svc.Register(ctx, &api.RegisterRequest{Identifier: "bob", Password: "pass123"})
	if err := m.EnableMFA(ctx, id.ID, mfaTestCode); api.StatusCode(err) != 400 {
		t.Fatalf("enable without setup = %v, want 400", err)
	}
	// disable 未启用 → 400。
	if err := m.DisableMFA(ctx, id.ID, mfaTestCode); api.StatusCode(err) != 400 {
		t.Fatalf("disable when not enabled = %v, want 400", err)
	}
}

// TestMFAManagementUnknownIdentity：自管理面对未知身份 → 404。
func TestMFAManagementUnknownIdentity(t *testing.T) {
	ctx := context.Background()
	svc, _, _ := newMFAEngine(t)
	m := svc.(api.MFAService)
	if _, err := m.SetupMFA(ctx, "no-such-id"); api.StatusCode(err) != 404 {
		t.Fatalf("setup unknown = %v, want 404", err)
	}
	if _, err := m.MFAStatus(ctx, "no-such-id"); api.StatusCode(err) != 404 {
		t.Fatalf("status unknown = %v, want 404", err)
	}
}

// ---- 登录门 + VerifyMFA（挑战态复用 iam_pending_tokens）----

func TestMFALoginGateAndVerifyChallenge(t *testing.T) {
	ctx := context.Background()
	svc, ids, _ := newMFAEngine(t)
	id := enrollMFA(t, svc, ids, ctx, "alice")

	first := pendingMFALogin(t, svc, ctx, "alice")
	// 错码 401；一次性（验证对错都消费）：重放正码同样 401。
	if _, err := svc.VerifyMFA(ctx, first.MFAToken, mfaWrongCode); api.StatusCode(err) != 401 {
		t.Fatalf("verify wrong code = %v, want 401", err)
	}
	if _, err := svc.VerifyMFA(ctx, first.MFAToken, mfaTestCode); api.StatusCode(err) != 401 {
		t.Fatalf("replay consumed token = %v, want 401（一次性）", err)
	}

	// 正码换真实会话：可 Verify、权限码已随挑战冻结。
	fresh := pendingMFALogin(t, svc, ctx, "alice")
	sess, err := svc.VerifyMFA(ctx, fresh.MFAToken, mfaTestCode)
	if err != nil {
		t.Fatalf("verify mfa: %v", err)
	}
	p, err := svc.Verify(ctx, sess.Token)
	if err != nil || p.ID != id.ID {
		t.Fatalf("verify mfa session: p=%+v err=%v", p, err)
	}
	// 挑战在权限解析之后：冻结的码集随挑战载荷还原（无角色 = 空集冻结）。
	if sess.Principal == nil || sess.Principal.PermissionCodes == nil {
		t.Fatalf("mfa session principal = %+v, want frozen (possibly empty) codes", sess.Principal)
	}
}

// TestMFALoginInTierGated：tier 化登录与 Login 共用签发尾，同样过 MFA 门。
func TestMFALoginInTierGated(t *testing.T) {
	ctx := context.Background()
	svc, ids, _ := newMFAEngine(t)
	enrollMFA(t, svc, ids, ctx, "alice")
	e := svc.(api.EIAMService)
	_, err := e.LoginInTier(ctx, &api.TieredLoginRequest{
		LoginRequest: api.LoginRequest{Identifier: "alice", Password: "pass123"}})
	var pending *api.PendingError
	if !errors.As(err, &pending) || pending.Kind != api.PendingMFA || pending.MFAToken == "" {
		t.Fatalf("login in tier = %v, want PendingError{%s}", err, api.PendingMFA)
	}
	sess, err := svc.VerifyMFA(ctx, pending.MFAToken, mfaTestCode)
	if err != nil {
		t.Fatalf("verify mfa: %v", err)
	}
	if p, err := svc.Verify(ctx, sess.Token); err != nil || p.ID == "" {
		t.Fatalf("verify session: %+v %v", p, err)
	}
}

// TestMFAVerifyGuards：入参缺失 401（对齐 Kotlin unauthorized「必填」）、
// 未知/伪造 token 401。
func TestMFAVerifyGuards(t *testing.T) {
	ctx := context.Background()
	svc, _, _ := newMFAEngine(t)
	if _, err := svc.VerifyMFA(ctx, "", mfaTestCode); api.StatusCode(err) != 401 {
		t.Fatalf("empty mfa token = %v, want 401", err)
	}
	if _, err := svc.VerifyMFA(ctx, "some-token", ""); api.StatusCode(err) != 401 {
		t.Fatalf("empty code = %v, want 401", err)
	}
	if _, err := svc.VerifyMFA(ctx, "no-such-token", mfaTestCode); api.StatusCode(err) != 401 {
		t.Fatalf("unknown token = %v, want 401", err)
	}
}

// TestMFAVerifyDisabledDuringChallenge：挑战期账号被停用 → 401（DB 当前状态
// 为准，对齐 Kotlin「挑战期间管理员被停用/停 MFA 的竞态以 DB 为准」）。
func TestMFAVerifyDisabledDuringChallenge(t *testing.T) {
	ctx := context.Background()
	svc, ids, _ := newMFAEngine(t)
	id := enrollMFA(t, svc, ids, ctx, "alice")
	pending := pendingMFALogin(t, svc, ctx, "alice")
	if err := ids.Update(ctx, id.ID, map[string]any{"status": "disabled"}); err != nil {
		t.Fatalf("disable identity: %v", err)
	}
	if _, err := svc.VerifyMFA(ctx, pending.MFAToken, mfaTestCode); api.StatusCode(err) != 401 {
		t.Fatalf("verify when account disabled = %v, want 401", err)
	}
}

// TestMFAVerifyMFADisabledDuringChallenge：挑战期 MFA 被停用（密钥清除）→
// 验码 401。
func TestMFAVerifyMFADisabledDuringChallenge(t *testing.T) {
	ctx := context.Background()
	svc, ids, _ := newMFAEngine(t)
	id := enrollMFA(t, svc, ids, ctx, "alice")
	pending := pendingMFALogin(t, svc, ctx, "alice")
	empty, off := "", false
	if err := ids.UpdateTotp(ctx, id.ID, &empty, &off); err != nil {
		t.Fatalf("clear totp: %v", err)
	}
	if _, err := svc.VerifyMFA(ctx, pending.MFAToken, mfaTestCode); api.StatusCode(err) != 401 {
		t.Fatalf("verify when mfa disabled = %v, want 401", err)
	}
}

// TestMFAExchangeSessionGated：外部身份兑换缝（宿主自验外部凭证，对齐 Kotlin
// 「企微扫码」凭据来源）同样过 MFA 门。
func TestMFAExchangeSessionGated(t *testing.T) {
	ctx := context.Background()
	svc, ids, _ := newMFAEngine(t)
	enrollMFA(t, svc, ids, ctx, "wecom-openid-1")
	_, err := svc.ExchangeSession(ctx, "wecom-openid-1")
	var pending *api.PendingError
	if !errors.As(err, &pending) || pending.Kind != api.PendingMFA {
		t.Fatalf("exchange session = %v, want PendingError{%s}", err, api.PendingMFA)
	}
	sess, err := svc.VerifyMFA(ctx, pending.MFAToken, mfaTestCode)
	if err != nil {
		t.Fatalf("verify mfa after exchange: %v", err)
	}
	if p, err := svc.Verify(ctx, sess.Token); err != nil || p.ID == "" {
		t.Fatalf("verify session: %+v %v", p, err)
	}
}

// ---- 租户 × MFA 组合：挑战载荷冻结目标租户会话参数 ----

// newTenantMFAEngine 构造租户三件套 + MFA 同装的引擎（pending store 共用，
// 与工厂装配形态一致）。
func newTenantMFAEngine(t *testing.T) (api.Service, api.EIAMService, *localiam.GormIdentityStore) {
	t.Helper()
	db := newEIAMDB(t)
	ids := localiam.NewGormIdentityStore(db)
	pending := localiam.NewGormPendingTokenStore(db)
	cfg, err := localiam.Config{TokenTTL: 100 * 365 * 24 * time.Hour}.Normalize()
	if err != nil {
		t.Fatalf("normalize config: %v", err)
	}
	var svc api.Service
	svc, err = localiam.NewEngine(cfg, ids,
		localiam.NewOpaqueIssuer(localiam.NewGormSessionStore(db), cfg.TokenTTL, false),
		localiam.WithMFA(ids, pending),
		localiam.WithTenants(localiam.NewGormTenantStore(db), localiam.NewGormMemberStore(db), pending),
		localiam.WithClock(func() time.Time { return mfaFrozen }))
	if err != nil {
		t.Fatalf("new engine: %v", err)
	}
	return svc, svc.(api.EIAMService), ids
}

// TestMFAWithTenantGate：唯一活跃成员静默进入 → MFA 挑战 → 会话钉死租户。
func TestMFAWithTenantGate(t *testing.T) {
	ctx := context.Background()
	svc, e, ids := newTenantMFAEngine(t)
	if _, err := e.CreateTenant(ctx, &api.TenantRequest{Code: "acme", Name: "Acme"}); err != nil {
		t.Fatalf("create tenant: %v", err)
	}
	id := enrollMFA(t, svc, ids, ctx, "emp-1")
	if _, err := e.EnsureMember(ctx, &api.EnsureMemberRequest{Identifier: "emp-1", TenantCode: "acme"}); err != nil {
		t.Fatalf("ensure member: %v", err)
	}
	// 唯一活跃成员 → 静默进入 → MFA 门下发挑战。
	p := pendingMFALogin(t, svc, ctx, "emp-1")
	sess, err := svc.VerifyMFA(ctx, p.MFAToken, mfaTestCode)
	if err != nil {
		t.Fatalf("verify mfa: %v", err)
	}
	if sess.Principal == nil || sess.Principal.TenantCode != "acme" || sess.Principal.Tier != "enterprise" {
		t.Fatalf("mfa session principal = %+v, want tenant acme + tier enterprise（挑战载荷冻结）",
			sess.Principal)
	}
	_ = id
}

// TestMFAAfterTenantSelection：多成员账号先过租户选择门，SelectTenant 免密
// 路径的签发同样过 MFA 门（防「选租户绕过 MFA」）。
func TestMFAAfterTenantSelection(t *testing.T) {
	ctx := context.Background()
	svc, e, ids := newTenantMFAEngine(t)
	for _, code := range []string{"acme", "globex"} {
		if _, err := e.CreateTenant(ctx, &api.TenantRequest{Code: code, Name: code}); err != nil {
			t.Fatalf("create tenant %s: %v", code, err)
		}
	}
	enrollMFA(t, svc, ids, ctx, "emp-2")
	for _, code := range []string{"acme", "globex"} {
		if _, err := e.EnsureMember(ctx, &api.EnsureMemberRequest{Identifier: "emp-2", TenantCode: code}); err != nil {
			t.Fatalf("ensure member %s: %v", code, err)
		}
	}
	// 多成员 → 先租户选择门。
	_, err := svc.Login(ctx, &api.LoginRequest{Identifier: "emp-2", Password: "pass123"})
	var sel *api.PendingError
	if !errors.As(err, &sel) || sel.Kind != api.PendingTenantSelection {
		t.Fatalf("login = %v, want tenant selection pending", err)
	}
	// 免密选择 → MFA 门（不能因选择态绕过）。
	_, err = svc.SelectTenant(ctx, &api.SelectTenantRequest{
		Identifier: "emp-2", TenantCode: "globex", SelectionToken: sel.SelectionToken})
	var mfaPending *api.PendingError
	if !errors.As(err, &mfaPending) || mfaPending.Kind != api.PendingMFA {
		t.Fatalf("select tenant = %v, want mfa pending（选择态不得绕过 MFA 门）", err)
	}
	sess, err := svc.VerifyMFA(ctx, mfaPending.MFAToken, mfaTestCode)
	if err != nil {
		t.Fatalf("verify mfa: %v", err)
	}
	if sess.Principal == nil || sess.Principal.TenantCode != "globex" {
		t.Fatalf("mfa session = %+v, want tenant globex（挑战载荷冻结目标租户）", sess.Principal)
	}
}

// TestMFASwitchTenantNotGated：会话内切换租户（已认证会话操作，非登录缝）
// 不过 MFA 门——直接换发目标租户会话。
func TestMFASwitchTenantNotGated(t *testing.T) {
	ctx := context.Background()
	svc, e, ids := newTenantMFAEngine(t)
	for _, code := range []string{"acme", "globex"} {
		if _, err := e.CreateTenant(ctx, &api.TenantRequest{Code: code, Name: code}); err != nil {
			t.Fatalf("create tenant %s: %v", code, err)
		}
	}
	enrollMFA(t, svc, ids, ctx, "emp-3")
	for _, code := range []string{"acme", "globex"} {
		if _, err := e.EnsureMember(ctx, &api.EnsureMemberRequest{Identifier: "emp-3", TenantCode: code}); err != nil {
			t.Fatalf("ensure member %s: %v", code, err)
		}
	}
	// Login（hint acme）→ MFA 门 → acme 会话。
	_, err := svc.Login(ctx, &api.LoginRequest{Identifier: "emp-3", Password: "pass123", TenantCode: "acme"})
	var p *api.PendingError
	if !errors.As(err, &p) || p.Kind != api.PendingMFA {
		t.Fatalf("login with hint = %v, want mfa pending", err)
	}
	sess, err := svc.VerifyMFA(ctx, p.MFAToken, mfaTestCode)
	if err != nil || sess.Principal.TenantCode != "acme" {
		t.Fatalf("verify mfa: %v %+v", err, sess.Principal)
	}
	// 会话内切换：直接换发（无挑战）。
	switched, err := e.SwitchTenant(ctx, sess.Token, "globex")
	if err != nil {
		t.Fatalf("switch tenant: %v（会话内切换不过 MFA 门）", err)
	}
	if switched.Principal.TenantCode != "globex" {
		t.Fatalf("switched = %+v, want globex", switched.Principal)
	}
}

// TestMFAPendingTokenStoreReuse：挑战态复用 iam_pending_tokens（kind=mfa），
// 与租户选择 token 同表互不串扰。
func TestMFAPendingTokenStoreReuse(t *testing.T) {
	ctx := context.Background()
	svc, ids, db := newMFAEngine(t)
	enrollMFA(t, svc, ids, ctx, "alice")
	p := pendingMFALogin(t, svc, ctx, "alice")
	var row localiam.PendingTokenModel
	if err := db.WithContext(ctx).First(&row, "token = ?", p.MFAToken).Error; err != nil {
		t.Fatalf("challenge not in iam_pending_tokens: %v", err)
	}
	if row.Kind != api.PendingKindMFA {
		t.Fatalf("pending kind = %q, want %q（复用 iam_pending_tokens）", row.Kind, api.PendingKindMFA)
	}
	if len(row.Payload) == 0 {
		t.Fatal("pending payload 为空")
	}
}
