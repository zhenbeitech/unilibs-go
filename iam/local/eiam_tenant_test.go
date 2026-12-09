package local_test

// EIAM 批次一（租户与成员）测试：装配激活路径与未装配旧行为路径都要测
// （DESIGN-EIAM §7 验收口径）。复用 engine_test.go 的 newEngine/statusCodes
// 助手（同包），不改动既有测试文件。

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/glebarez/sqlite"
	"gorm.io/gorm"

	api "code.zhenbei.tech/unilibs/iam/api"
	localiam "code.zhenbei.tech/unilibs/iam/local"
)

// newEIAMDB 在既有四表之外补 EIAM 新表（sqlite 经 AutoMigrate，DESIGN-EIAM §3.3）。
func newEIAMDB(t *testing.T) *gorm.DB {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	if err := db.AutoMigrate(&localiam.IdentityModel{}, &localiam.SessionModel{}, &localiam.RoleAssignmentModel{},
		&localiam.LoginFailureModel{}, &localiam.TenantModel{}, &localiam.MemberModel{}, &localiam.PendingTokenModel{}); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return db
}

// newTenantEngine 构造装配了租户三件套的引擎（EIAM 模式）。
func newTenantEngine(t *testing.T, cfg localiam.Config) (api.Service, *localiam.GormIdentityStore, *gorm.DB) {
	t.Helper()
	db := newEIAMDB(t)
	svc, store := newEngine(t, db, cfg,
		localiam.WithTenants(localiam.NewGormTenantStore(db), localiam.NewGormMemberStore(db),
			localiam.NewGormPendingTokenStore(db)))
	return svc, store, db
}

// ensureTenant 建租户 + 建一个带口令的员工身份（Register 建号 + EnsureMember 挂
// 成员并回填 enterprise 分层）。
func ensureTenant(t *testing.T, svc api.Service, ctx context.Context, code, name, identifier, password string) *api.Member {
	t.Helper()
	if _, err := svc.(api.EIAMService).CreateTenant(ctx, &api.TenantRequest{Code: code, Name: name}); err != nil {
		t.Fatalf("create tenant %s: %v", code, err)
	}
	if _, err := svc.Register(ctx, &api.RegisterRequest{Identifier: identifier, Password: password}); err != nil {
		t.Fatalf("register %s: %v", identifier, err)
	}
	m, err := svc.(api.EIAMService).EnsureMember(ctx, &api.EnsureMemberRequest{
		Identifier: identifier, TenantCode: code,
	})
	if err != nil {
		t.Fatalf("ensure member %s→%s: %v", identifier, code, err)
	}
	return m
}

// ---- 单租户缺省路径回归（内核纯净性）----

// TestKernelLoginUnchangedWithoutTenantDeps：未装配租户扩展 = CIAM 内核，
// 登录路径与扩展前逐字节等价（无租户上下文、无成员校验——即便成员行存在）。
func TestKernelLoginUnchangedWithoutTenantDeps(t *testing.T) {
	ctx := context.Background()
	db := newEIAMDB(t)
	svc, store := newEngine(t, db, localiam.Config{TokenTTL: time.Hour})
	id, err := svc.Register(ctx, &api.RegisterRequest{Identifier: "ciam-user", Password: "pass123"})
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	// 手工塞入成员关系与分层（绕过装配面）：未装配时登录不得感知它们。
	members := localiam.NewGormMemberStore(db)
	if err := members.Upsert(ctx, &api.Member{IdentityID: id.ID, TenantCode: "acme"}); err != nil {
		t.Fatalf("seed membership: %v", err)
	}
	if err := store.SetBackendTier(ctx, id.ID, "enterprise"); err != nil {
		t.Fatalf("seed tier: %v", err)
	}
	sess, err := svc.Login(ctx, &api.LoginRequest{Identifier: "ciam-user", Password: "pass123"})
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	if sess.Principal.TenantCode != "" || sess.Principal.Tier != "" || sess.Principal.DataScope != "" ||
		sess.Principal.PrincipalType != "" {
		t.Fatalf("kernel session carries EIAM context: %+v", sess.Principal)
	}
	p, err := svc.Verify(ctx, sess.Token)
	if err != nil || p.TenantCode != "" {
		t.Fatalf("verify: p=%+v err=%v", p, err)
	}
	// 未装配 SelectTenant 仍 501（既有 TestSelectTenantNotImplemented 的语义在此
	// 以成员行存在的前提复验：门数据不激活未装配的方法面）。
	if _, err := svc.SelectTenant(ctx, &api.SelectTenantRequest{Identifier: "ciam-user",
		Password: "pass123", TenantCode: "acme"}); statusCodes(err) != 501 {
		t.Fatalf("unassembled SelectTenant = %v, want 501", err)
	}
}

// TestAssembledUntieredAccountStaysKernel：装配租户扩展后，空分层账号（CIAM
// 消费者）不做成员校验，签发空租户会话（§4.2：否则 WithTenants 一装配就把
// 平台/消费者账号全锁死）。
func TestAssembledUntieredAccountStaysKernel(t *testing.T) {
	ctx := context.Background()
	svc, _, _ := newTenantEngine(t, localiam.Config{TokenTTL: time.Hour})
	if _, err := svc.Register(ctx, &api.RegisterRequest{Identifier: "consumer", Password: "pass123"}); err != nil {
		t.Fatalf("register: %v", err)
	}
	sess, err := svc.Login(ctx, &api.LoginRequest{Identifier: "consumer", Password: "pass123"})
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	if sess.Principal.TenantCode != "" || sess.Principal.Tier != "" {
		t.Fatalf("untiered session carries tenant context: %+v", sess.Principal)
	}
	if _, err := svc.Verify(ctx, sess.Token); err != nil {
		t.Fatalf("verify: %v", err)
	}
}

// TestTierReaderMissingFallsBackToKernel：自备身份存储未实现 IdentityTierStore
// 时分层不可读 → 一律空分层（门不生效，内核语义），不构成装配错误。
func TestTierReaderMissingFallsBackToKernel(t *testing.T) {
	ctx := context.Background()
	db := newEIAMDB(t)
	tierless := struct{ api.IdentityStore }{localiam.NewGormIdentityStore(db)}
	cfg, err := localiam.Config{TokenTTL: time.Hour}.Normalize()
	if err != nil {
		t.Fatalf("normalize: %v", err)
	}
	engine, err := localiam.NewEngine(cfg, tierless, localiam.NewOpaqueIssuer(localiam.NewGormSessionStore(db), cfg.TokenTTL, false),
		localiam.WithTenants(localiam.NewGormTenantStore(db), localiam.NewGormMemberStore(db), localiam.NewGormPendingTokenStore(db)))
	if err != nil {
		t.Fatalf("new engine: %v", err)
	}
	var svc api.Service = engine
	esvc := svc.(api.EIAMService)
	if _, err := esvc.CreateTenant(ctx, &api.TenantRequest{Code: "acme"}); err != nil {
		t.Fatalf("create tenant: %v", err)
	}
	// 建号直接经底层 store（身份无口令路径不影响断言目标）。
	raw := localiam.NewGormIdentityStore(db)
	rec := &api.Record{Identity: api.Identity{ID: api.NewUUID(), Identifier: "emp", Status: api.StatusNormal}}
	if err := raw.Create(ctx, rec); err != nil {
		t.Fatalf("create identity: %v", err)
	}
	if err := localiam.NewGormMemberStore(db).Upsert(ctx, &api.Member{IdentityID: rec.ID, TenantCode: "acme"}); err != nil {
		t.Fatalf("upsert member: %v", err)
	}
	// 分层通道缺席：成员行存在也不进门（tierless store 的分层列不可读）。
	id, err := svc.GetByIdentifier(ctx, "emp")
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	_ = id
	sess, err := svc.ExchangeSession(ctx, "emp")
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}
	if sess.Principal.TenantCode != "" {
		t.Fatalf("tierless session pinned tenant: %+v", sess.Principal)
	}
}

// ---- 租户治理 ----

func TestTenantGovernance(t *testing.T) {
	ctx := context.Background()
	svc, _, _ := newTenantEngine(t, localiam.Config{TokenTTL: time.Hour})
	e := svc.(api.EIAMService)

	created, err := e.CreateTenant(ctx, &api.TenantRequest{Code: "acme", Name: "Acme Ltd"})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if created.Status != api.TenantStatusEnabled || created.Name != "Acme Ltd" || created.Code != "acme" {
		t.Fatalf("created tenant = %+v", created)
	}
	if created.CreatedAt.IsZero() || created.UpdatedAt.IsZero() {
		t.Fatalf("created tenant timestamps zero: %+v", created)
	}
	// code 冲突 → 409；空 code → 400。
	if _, err := e.CreateTenant(ctx, &api.TenantRequest{Code: "acme"}); statusCodes(err) != 409 {
		t.Fatalf("dup create = %v, want 409", err)
	}
	if _, err := e.CreateTenant(ctx, &api.TenantRequest{}); statusCodes(err) != 400 {
		t.Fatalf("empty code = %v, want 400", err)
	}

	got, err := e.GetTenant(ctx, "acme")
	if err != nil || got.Name != "Acme Ltd" {
		t.Fatalf("get: t=%+v err=%v", got, err)
	}
	if _, err := e.GetTenant(ctx, "ghost"); statusCodes(err) != 404 {
		t.Fatalf("get missing = %v, want 404", err)
	}

	if _, err := e.CreateTenant(ctx, &api.TenantRequest{Code: "beta"}); err != nil {
		t.Fatalf("create beta: %v", err)
	}
	list, err := e.ListTenants(ctx)
	if err != nil || len(list) != 2 {
		t.Fatalf("list: n=%d err=%v", len(list), err)
	}

	if err := e.SetTenantStatus(ctx, "acme", api.TenantStatusDisabled); err != nil {
		t.Fatalf("disable: %v", err)
	}
	got, _ = e.GetTenant(ctx, "acme")
	if got.Status != api.TenantStatusDisabled {
		t.Fatalf("status = %q, want disabled", got.Status)
	}
	if err := e.SetTenantStatus(ctx, "ghost", api.TenantStatusDisabled); statusCodes(err) != 404 {
		t.Fatalf("disable missing = %v, want 404", err)
	}
	if err := e.SetTenantStatus(ctx, "acme", "frozen"); statusCodes(err) != 400 {
		t.Fatalf("invalid status = %v, want 400", err)
	}
}

// ---- 成员建档（EnsureMember）----

func TestEnsureMember(t *testing.T) {
	ctx := context.Background()
	svc, store, _ := newTenantEngine(t, localiam.Config{TokenTTL: time.Hour})
	e := svc.(api.EIAMService)
	if _, err := e.CreateTenant(ctx, &api.TenantRequest{Code: "acme", Name: "Acme"}); err != nil {
		t.Fatalf("create tenant: %v", err)
	}

	// 未命中建档：空口令摘要（Login 恒 401）+ membership + 分层回填 enterprise。
	m, err := e.EnsureMember(ctx, &api.EnsureMemberRequest{
		Identifier: "emp-1", TenantCode: "acme", DisplayName: "张三", Email: "z@ac.me",
	})
	if err != nil {
		t.Fatalf("ensure: %v", err)
	}
	if m.MemberType != api.MemberTypeStandard || m.Status != api.MemberStatusActive {
		t.Fatalf("member defaults = %+v", m)
	}
	if _, err := svc.Login(ctx, &api.LoginRequest{Identifier: "emp-1", Password: "whatever"}); statusCodes(err) != 401 {
		t.Fatalf("empty-password login = %v, want 401", err)
	}
	tier, err := store.BackendTier(ctx, m.IdentityID)
	if err != nil || tier != "enterprise" {
		t.Fatalf("backfilled tier = %q err=%v, want enterprise", tier, err)
	}

	// 幂等：重跑不建新身份、不重置成员状态。
	if err := e.SetMemberStatus(ctx, m.IdentityID, "acme", api.MemberStatusDisabled); err != nil {
		t.Fatalf("disable member: %v", err)
	}
	m2, err := e.EnsureMember(ctx, &api.EnsureMemberRequest{Identifier: "emp-1", TenantCode: "acme"})
	if err != nil {
		t.Fatalf("re-ensure: %v", err)
	}
	if m2.Status != api.MemberStatusDisabled {
		t.Fatalf("re-ensure reset status: %+v", m2)
	}
	page, err := e.ListMembers(ctx, "acme", 1, 20)
	if err != nil || page.Page.Total != 1 {
		t.Fatalf("members after re-ensure: %+v err=%v", page, err)
	}

	// 命中既有身份：回填空缺（display_name/email 只补空），不覆盖既有值。
	reg, err := svc.Register(ctx, &api.RegisterRequest{Identifier: "emp-2", Password: "pass123", DisplayName: "已有名"})
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	m3, err := e.EnsureMember(ctx, &api.EnsureMemberRequest{
		Identifier: "emp-2", TenantCode: "acme", DisplayName: "新名", Email: "e@ac.me",
	})
	if err != nil {
		t.Fatalf("ensure existing: %v", err)
	}
	if m3.IdentityID != reg.ID {
		t.Fatalf("ensure existing reused identity: %+v", m3)
	}
	got, _ := svc.Get(ctx, reg.ID)
	if got.DisplayName != "已有名" || got.Email != "e@ac.me" {
		t.Fatalf("backfill overwrote: %+v", got)
	}

	// 目标租户不存在 → 400；Identifiers 列表依赖多标识批次 → 501。
	if _, err := e.EnsureMember(ctx, &api.EnsureMemberRequest{Identifier: "emp-3", TenantCode: "ghost"}); statusCodes(err) != 400 {
		t.Fatalf("unknown tenant = %v, want 400", err)
	}
	if _, err := e.EnsureMember(ctx, &api.EnsureMemberRequest{Identifier: "emp-3", TenantCode: "acme",
		Identifiers: []api.Identifier{{Type: "phone", Value: "13800000000"}}}); statusCodes(err) != 501 {
		t.Fatalf("identifiers = %v, want 501", err)
	}
	// 空请求 → 400。
	if _, err := e.EnsureMember(ctx, &api.EnsureMemberRequest{}); statusCodes(err) != 400 {
		t.Fatalf("empty req = %v, want 400", err)
	}
}

// TestMemberStoreUpsertSemantics：Upsert 更新 member_type/is_primary 但不覆写
// 既有 status；ListActiveTenantRefs 只返回 active 成员 × enabled 租户，
// is_primary 优先。
func TestMemberStoreUpsertSemantics(t *testing.T) {
	ctx := context.Background()
	db := newEIAMDB(t)
	tenants := localiam.NewGormTenantStore(db)
	members := localiam.NewGormMemberStore(db)
	for _, code := range []string{"acme", "beta", "gamma"} {
		if err := tenants.Create(ctx, &api.Tenant{Code: code}); err != nil {
			t.Fatalf("create tenant: %v", err)
		}
	}
	id := api.NewUUID()
	m := &api.Member{IdentityID: id, TenantCode: "acme", MemberType: api.MemberTypeAdmin, IsPrimary: true}
	if err := members.Upsert(ctx, m); err != nil {
		t.Fatalf("upsert: %v", err)
	}
	if err := members.Upsert(ctx, &api.Member{IdentityID: id, TenantCode: "beta"}); err != nil {
		t.Fatalf("upsert beta: %v", err)
	}
	if err := members.Upsert(ctx, &api.Member{IdentityID: id, TenantCode: "gamma"}); err != nil {
		t.Fatalf("upsert gamma: %v", err)
	}
	// 二次 Upsert 改类型，不碰状态；停用后仍不被复活。
	if err := members.Upsert(ctx, &api.Member{IdentityID: id, TenantCode: "acme", MemberType: api.MemberTypeExternal}); err != nil {
		t.Fatalf("re-upsert: %v", err)
	}
	got, err := members.Get(ctx, id, "acme")
	if err != nil || got.MemberType != api.MemberTypeExternal || got.Status != api.MemberStatusActive {
		t.Fatalf("re-upsert result = %+v err=%v", got, err)
	}
	if err := members.SetStatus(ctx, id, "gamma", api.MemberStatusDisabled); err != nil {
		t.Fatalf("disable gamma: %v", err)
	}
	if err := members.Upsert(ctx, &api.Member{IdentityID: id, TenantCode: "gamma"}); err != nil {
		t.Fatalf("upsert disabled: %v", err)
	}
	got, _ = members.Get(ctx, id, "gamma")
	if got.Status != api.MemberStatusDisabled {
		t.Fatalf("upsert revived disabled member: %+v", got)
	}
	// 停用租户 beta → 不再是候选。
	if err := tenants.SetStatus(ctx, "beta", api.TenantStatusDisabled); err != nil {
		t.Fatalf("disable tenant beta: %v", err)
	}
	refs, err := members.ListActiveTenantRefs(ctx, id)
	if err != nil {
		t.Fatalf("refs: %v", err)
	}
	if len(refs) != 1 || refs[0].Code != "acme" || refs[0].ID != "acme" {
		t.Fatalf("refs = %+v, want only acme", refs)
	}
	// is_primary 优先：重新启用 beta 后，primary(acme) 排最前。
	_ = tenants.SetStatus(ctx, "beta", api.TenantStatusEnabled)
	refs, _ = members.ListActiveTenantRefs(ctx, id)
	if len(refs) != 2 || refs[0].Code != "acme" {
		t.Fatalf("refs order = %+v, want primary first", refs)
	}
	// 全停后无候选。
	_ = members.SetStatus(ctx, id, "acme", api.MemberStatusDisabled)
	_ = members.SetStatus(ctx, id, "beta", api.MemberStatusDisabled)
	refs, _ = members.ListActiveTenantRefs(ctx, id)
	if len(refs) != 0 {
		t.Fatalf("refs after disable = %+v, want empty", refs)
	}
}

// ---- 登录多租户门 ----

// TestLoginSingleMembershipSilent：唯一活跃成员关系 → 静默签发带租户会话，
// 权限码/租户一起冻结；Verify 还原租户上下文。
func TestLoginSingleMembershipSilent(t *testing.T) {
	ctx := context.Background()
	svc, _, _ := newTenantEngine(t, localiam.Config{TokenTTL: time.Hour})
	ensureTenant(t, svc, ctx, "acme", "Acme", "emp@ac.me", "pass123")

	sess, err := svc.Login(ctx, &api.LoginRequest{Identifier: "emp@ac.me", Password: "pass123"})
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	if sess.Principal.TenantCode != "acme" || sess.Principal.Tier != "enterprise" {
		t.Fatalf("session tenant/tier = %q/%q, want acme/enterprise",
			sess.Principal.TenantCode, sess.Principal.Tier)
	}
	p, err := svc.Verify(ctx, sess.Token)
	if err != nil || p.TenantCode != "acme" || p.Tier != "enterprise" {
		t.Fatalf("verify: p=%+v err=%v", p, err)
	}
}

// TestLoginMultiMembershipPendingGate：多活跃成员关系 → PendingError
// {tenant_selection_required}（409）+ 一次性 SelectionToken + 全量候选；
// SelectTenant 免密路径换目标租户会话；token 重放与挪用都 401。
func TestLoginMultiMembershipPendingGate(t *testing.T) {
	ctx := context.Background()
	svc, _, _ := newTenantEngine(t, localiam.Config{TokenTTL: time.Hour})
	e := svc.(api.EIAMService)
	if _, err := e.CreateTenant(ctx, &api.TenantRequest{Code: "acme", Name: "Acme"}); err != nil {
		t.Fatalf("create acme: %v", err)
	}
	if _, err := e.CreateTenant(ctx, &api.TenantRequest{Code: "beta", Name: "Beta"}); err != nil {
		t.Fatalf("create beta: %v", err)
	}
	if _, err := svc.Register(ctx, &api.RegisterRequest{Identifier: "multi", Password: "pass123"}); err != nil {
		t.Fatalf("register: %v", err)
	}
	for _, tc := range []string{"acme", "beta"} {
		if _, err := e.EnsureMember(ctx, &api.EnsureMemberRequest{Identifier: "multi", TenantCode: tc}); err != nil {
			t.Fatalf("ensure member %s: %v", tc, err)
		}
	}

	_, err := svc.Login(ctx, &api.LoginRequest{Identifier: "multi", Password: "pass123"})
	var pending *api.PendingError
	if !errors.As(err, &pending) || pending.Kind != api.PendingTenantSelection || pending.Code != 409 {
		t.Fatalf("login = %v, want tenant_selection_required 409", err)
	}
	if pending.SelectionToken == "" || len(pending.AvailableTenants) != 2 {
		t.Fatalf("pending = %+v", pending)
	}
	codes := map[string]bool{}
	for _, ref := range pending.AvailableTenants {
		codes[ref.Code] = true
		if ref.Name == "" {
			t.Fatalf("candidate missing name: %+v", ref)
		}
	}
	if !codes["acme"] || !codes["beta"] {
		t.Fatalf("candidates = %+v", pending.AvailableTenants)
	}

	// 免密路径：SelectionToken + Identifier → 目标租户会话。
	sess, err := svc.SelectTenant(ctx, &api.SelectTenantRequest{
		SelectionToken: pending.SelectionToken, Identifier: "multi", TenantCode: "beta",
	})
	if err != nil {
		t.Fatalf("select tenant: %v", err)
	}
	if sess.Principal.TenantCode != "beta" {
		t.Fatalf("selected tenant = %q, want beta", sess.Principal.TenantCode)
	}
	if p, err := svc.Verify(ctx, sess.Token); err != nil || p.TenantCode != "beta" {
		t.Fatalf("verify selected: p=%+v err=%v", p, err)
	}
	// 一次性：重放已消费 token → 401。
	if _, err := svc.SelectTenant(ctx, &api.SelectTenantRequest{
		SelectionToken: pending.SelectionToken, Identifier: "multi", TenantCode: "acme",
	}); statusCodes(err) != 401 {
		t.Fatalf("replay selection token = %v, want 401", err)
	}

	// 挪用防护：他人的 Identifier 消不了我的 token（token 同时被烧毁）。
	_, err = svc.Login(ctx, &api.LoginRequest{Identifier: "multi", Password: "pass123"})
	if !errors.As(err, &pending) {
		t.Fatalf("relogin = %v, want pending", err)
	}
	if _, err := svc.SelectTenant(ctx, &api.SelectTenantRequest{
		SelectionToken: pending.SelectionToken, Identifier: "someone-else", TenantCode: "acme",
	}); statusCodes(err) != 401 {
		t.Fatalf("borrowed identifier = %v, want 401", err)
	}
	// 被烧掉的 token 不可再用（上面验证失败即消费）。
	if _, err := svc.SelectTenant(ctx, &api.SelectTenantRequest{
		SelectionToken: pending.SelectionToken, Identifier: "multi", TenantCode: "acme",
	}); statusCodes(err) != 401 {
		t.Fatalf("burnt token = %v, want 401", err)
	}
}

// TestLoginTenantCodeHint：LoginRequest.tenant_code 是偏好 hint——命中活跃
// 成员集静默进入；未命中被忽略（不拒绝），落回门的缺省规则。
func TestLoginTenantCodeHint(t *testing.T) {
	ctx := context.Background()
	svc, _, _ := newTenantEngine(t, localiam.Config{TokenTTL: time.Hour})
	e := svc.(api.EIAMService)
	for _, tc := range []string{"acme", "beta"} {
		if _, err := e.CreateTenant(ctx, &api.TenantRequest{Code: tc}); err != nil {
			t.Fatalf("create %s: %v", tc, err)
		}
	}
	if _, err := svc.Register(ctx, &api.RegisterRequest{Identifier: "hinty", Password: "pass123"}); err != nil {
		t.Fatalf("register: %v", err)
	}
	for _, tc := range []string{"acme", "beta"} {
		if _, err := e.EnsureMember(ctx, &api.EnsureMemberRequest{Identifier: "hinty", TenantCode: tc}); err != nil {
			t.Fatalf("ensure %s: %v", tc, err)
		}
	}
	// hint 命中 → 静默进入 beta。
	sess, err := svc.Login(ctx, &api.LoginRequest{Identifier: "hinty", Password: "pass123", TenantCode: "beta"})
	if err != nil {
		t.Fatalf("login with hint: %v", err)
	}
	if sess.Principal.TenantCode != "beta" {
		t.Fatalf("hinted tenant = %q, want beta", sess.Principal.TenantCode)
	}
	// 错误 hint → 忽略不拒绝 → 多成员下发 PendingError。
	_, err = svc.Login(ctx, &api.LoginRequest{Identifier: "hinty", Password: "pass123", TenantCode: "ghost"})
	var pending *api.PendingError
	if !errors.As(err, &pending) || pending.Kind != api.PendingTenantSelection {
		t.Fatalf("wrong hint = %v, want pending", err)
	}
	// 唯一成员 + 错误 hint → 仍静默进入该唯一租户。
	if err := e.SetMemberStatus(ctx, sess.Principal.ID, "beta", api.MemberStatusDisabled); err != nil {
		t.Fatalf("disable beta membership: %v", err)
	}
	sess2, err := svc.Login(ctx, &api.LoginRequest{Identifier: "hinty", Password: "pass123", TenantCode: "ghost"})
	if err != nil {
		t.Fatalf("login single with wrong hint: %v", err)
	}
	if sess2.Principal.TenantCode != "acme" {
		t.Fatalf("fallback tenant = %q, want acme", sess2.Principal.TenantCode)
	}
}

// TestLoginNoActiveMembershipForbidden：企业分层账号零活跃成员 → 403
// （无任何活跃成员关系，视同禁用）。
func TestLoginNoActiveMembershipForbidden(t *testing.T) {
	ctx := context.Background()
	svc, _, _ := newTenantEngine(t, localiam.Config{TokenTTL: time.Hour})
	m := ensureTenant(t, svc, ctx, "acme", "Acme", "lone", "pass123")
	e := svc.(api.EIAMService)
	if err := e.SetMemberStatus(ctx, m.IdentityID, "acme", api.MemberStatusDisabled); err != nil {
		t.Fatalf("disable: %v", err)
	}
	if _, err := svc.Login(ctx, &api.LoginRequest{Identifier: "lone", Password: "pass123"}); statusCodes(err) != 403 {
		t.Fatalf("login without membership = %v, want 403", err)
	}
}

// TestDisabledTenantBlocksLogin：停用租户不再是登录候选——唯一成员租户停用
// → 403；多成员时从候选集剔除。
func TestDisabledTenantBlocksLogin(t *testing.T) {
	ctx := context.Background()
	svc, _, _ := newTenantEngine(t, localiam.Config{TokenTTL: time.Hour})
	e := svc.(api.EIAMService)
	m := ensureTenant(t, svc, ctx, "acme", "Acme", "solo", "pass123")
	if _, err := e.CreateTenant(ctx, &api.TenantRequest{Code: "beta"}); err != nil {
		t.Fatalf("create beta: %v", err)
	}
	if _, err := e.EnsureMember(ctx, &api.EnsureMemberRequest{Identifier: "solo", TenantCode: "beta"}); err != nil {
		t.Fatalf("ensure beta: %v", err)
	}
	// 双成员 → pending；停用 acme 后唯一候选 beta 静默进入。
	if err := e.SetTenantStatus(ctx, "acme", api.TenantStatusDisabled); err != nil {
		t.Fatalf("disable tenant: %v", err)
	}
	sess, err := svc.Login(ctx, &api.LoginRequest{Identifier: "solo", Password: "pass123"})
	if err != nil || sess.Principal.TenantCode != "beta" {
		t.Fatalf("login after tenant disabled: sess=%+v err=%v", sess, err)
	}
	// beta 也停用 → 零活跃候选 → 403。
	if err := e.SetTenantStatus(ctx, "beta", api.TenantStatusDisabled); err != nil {
		t.Fatalf("disable beta: %v", err)
	}
	_ = m
	if _, err := svc.Login(ctx, &api.LoginRequest{Identifier: "solo", Password: "pass123"}); statusCodes(err) != 403 {
		t.Fatalf("all tenants disabled = %v, want 403", err)
	}
}

// TestExchangeSessionTenantGate：兑换缝与 Login 同门（§4.2）——多成员同样下发
// PendingError，单成员静默钉死。
func TestExchangeSessionTenantGate(t *testing.T) {
	ctx := context.Background()
	svc, _, _ := newTenantEngine(t, localiam.Config{TokenTTL: time.Hour})
	ensureTenant(t, svc, ctx, "acme", "Acme", "exchanger", "pass123")
	sess, err := svc.ExchangeSession(ctx, "exchanger")
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}
	if sess.Principal.TenantCode != "acme" {
		t.Fatalf("exchange tenant = %q, want acme", sess.Principal.TenantCode)
	}
	e := svc.(api.EIAMService)
	if _, err := e.CreateTenant(ctx, &api.TenantRequest{Code: "beta"}); err != nil {
		t.Fatalf("create beta: %v", err)
	}
	if _, err := e.EnsureMember(ctx, &api.EnsureMemberRequest{Identifier: "exchanger", TenantCode: "beta"}); err != nil {
		t.Fatalf("ensure beta: %v", err)
	}
	_, err = svc.ExchangeSession(ctx, "exchanger")
	var pending *api.PendingError
	if !errors.As(err, &pending) || pending.Kind != api.PendingTenantSelection {
		t.Fatalf("exchange multi = %v, want pending", err)
	}
}

// ---- SelectTenant ----

func TestSelectTenantPathsAndValidation(t *testing.T) {
	ctx := context.Background()
	svc, _, _ := newTenantEngine(t, localiam.Config{TokenTTL: time.Hour})
	e := svc.(api.EIAMService)
	for _, tc := range []string{"acme", "beta"} {
		if _, err := e.CreateTenant(ctx, &api.TenantRequest{Code: tc}); err != nil {
			t.Fatalf("create %s: %v", tc, err)
		}
	}
	if _, err := svc.Register(ctx, &api.RegisterRequest{Identifier: "sel", Password: "pass123"}); err != nil {
		t.Fatalf("register: %v", err)
	}
	for _, tc := range []string{"acme", "beta"} {
		if _, err := e.EnsureMember(ctx, &api.EnsureMemberRequest{Identifier: "sel", TenantCode: tc}); err != nil {
			t.Fatalf("ensure %s: %v", tc, err)
		}
	}
	// 请求形状：缺 TenantCode → 400；两条路径都没给全 → 400；未知 token → 401。
	if _, err := svc.SelectTenant(ctx, &api.SelectTenantRequest{Identifier: "sel", Password: "pass123"}); statusCodes(err) != 400 {
		t.Fatalf("no tenant = %v, want 400", err)
	}
	if _, err := svc.SelectTenant(ctx, &api.SelectTenantRequest{TenantCode: "acme"}); statusCodes(err) != 400 {
		t.Fatalf("no path = %v, want 400", err)
	}
	if _, err := svc.SelectTenant(ctx, &api.SelectTenantRequest{SelectionToken: "junk",
		Identifier: "sel", TenantCode: "acme"}); statusCodes(err) != 401 {
		t.Fatalf("junk token = %v, want 401", err)
	}
	// 密码重登路径：目标成员关系 → 钉死会话；错密码 → 401；非成员租户 → 403。
	sess, err := svc.SelectTenant(ctx, &api.SelectTenantRequest{
		Identifier: "sel", Password: "pass123", TenantCode: "acme",
	})
	if err != nil || sess.Principal.TenantCode != "acme" {
		t.Fatalf("password path: sess=%+v err=%v", sess, err)
	}
	if _, err := svc.SelectTenant(ctx, &api.SelectTenantRequest{
		Identifier: "sel", Password: "wrong", TenantCode: "acme",
	}); statusCodes(err) != 401 {
		t.Fatalf("wrong password = %v, want 401", err)
	}
	if _, err := e.CreateTenant(ctx, &api.TenantRequest{Code: "gamma"}); err != nil {
		t.Fatalf("create gamma: %v", err)
	}
	if _, err := svc.SelectTenant(ctx, &api.SelectTenantRequest{
		Identifier: "sel", Password: "pass123", TenantCode: "gamma",
	}); statusCodes(err) != 403 {
		t.Fatalf("non-member tenant = %v, want 403", err)
	}
	// 免密路径缺 Identifier → 400（服务端强制同款）。
	if _, err := svc.SelectTenant(ctx, &api.SelectTenantRequest{SelectionToken: "junk", TenantCode: "acme"}); statusCodes(err) != 400 {
		t.Fatalf("token without identifier = %v, want 400", err)
	}
}

// ---- Verify 成员执法 ----

// TestVerifyMembershipEnforcement：成员停用 → 既有会话下次 Verify 403；
// 复启后恢复。
func TestVerifyMembershipEnforcement(t *testing.T) {
	ctx := context.Background()
	svc, _, _ := newTenantEngine(t, localiam.Config{TokenTTL: time.Hour})
	m := ensureTenant(t, svc, ctx, "acme", "Acme", "guard", "pass123")
	e := svc.(api.EIAMService)
	sess, err := svc.Login(ctx, &api.LoginRequest{Identifier: "guard", Password: "pass123"})
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	if _, err := svc.Verify(ctx, sess.Token); err != nil {
		t.Fatalf("verify before: %v", err)
	}
	if err := e.SetMemberStatus(ctx, m.IdentityID, "acme", api.MemberStatusDisabled); err != nil {
		t.Fatalf("disable: %v", err)
	}
	if _, err := svc.Verify(ctx, sess.Token); statusCodes(err) != 403 {
		t.Fatalf("verify disabled = %v, want 403", err)
	}
	if err := e.SetMemberStatus(ctx, m.IdentityID, "acme", api.MemberStatusActive); err != nil {
		t.Fatalf("re-enable: %v", err)
	}
	if _, err := svc.Verify(ctx, sess.Token); err != nil {
		t.Fatalf("verify re-enabled: %v", err)
	}
}

// ---- SwitchTenant ----

func TestSwitchTenantOpaque(t *testing.T) {
	ctx := context.Background()
	svc, _, _ := newTenantEngine(t, localiam.Config{TokenTTL: time.Hour})
	e := svc.(api.EIAMService)
	for _, tc := range []string{"acme", "beta"} {
		if _, err := e.CreateTenant(ctx, &api.TenantRequest{Code: tc}); err != nil {
			t.Fatalf("create %s: %v", tc, err)
		}
	}
	if _, err := svc.Register(ctx, &api.RegisterRequest{Identifier: "switcher", Password: "pass123"}); err != nil {
		t.Fatalf("register: %v", err)
	}
	for _, tc := range []string{"acme", "beta"} {
		if _, err := e.EnsureMember(ctx, &api.EnsureMemberRequest{Identifier: "switcher", TenantCode: tc}); err != nil {
			t.Fatalf("ensure %s: %v", tc, err)
		}
	}
	sess, err := svc.Login(ctx, &api.LoginRequest{Identifier: "switcher", Password: "pass123", TenantCode: "acme"})
	if err != nil || sess.Principal.TenantCode != "acme" {
		t.Fatalf("login: sess=%+v err=%v", sess, err)
	}
	next, err := e.SwitchTenant(ctx, sess.Token, "beta")
	if err != nil {
		t.Fatalf("switch: %v", err)
	}
	if next.Principal.TenantCode != "beta" || next.Token == sess.Token {
		t.Fatalf("switched = %+v", next.Principal)
	}
	if p, err := svc.Verify(ctx, next.Token); err != nil || p.TenantCode != "beta" {
		t.Fatalf("verify switched: p=%+v err=%v", p, err)
	}
	// opaque：旧 token 已作废。
	if _, err := svc.Verify(ctx, sess.Token); statusCodes(err) != 401 {
		t.Fatalf("old token = %v, want 401", err)
	}
	// 非成员目标 → 403；同租户 → 400；坏 token → 401。
	if _, err := e.CreateTenant(ctx, &api.TenantRequest{Code: "gamma"}); err != nil {
		t.Fatalf("create gamma: %v", err)
	}
	if _, err := e.SwitchTenant(ctx, next.Token, "gamma"); statusCodes(err) != 403 {
		t.Fatalf("switch non-member = %v, want 403", err)
	}
	if _, err := e.SwitchTenant(ctx, next.Token, "beta"); statusCodes(err) != 400 {
		t.Fatalf("switch same = %v, want 400", err)
	}
	if _, err := e.SwitchTenant(ctx, "no-such-token", "acme"); statusCodes(err) != 401 {
		t.Fatalf("switch bad token = %v, want 401", err)
	}
}

// TestSwitchTenantJWTNoRevocation：jwt 模式仅换发——旧 token 到 TTL 自然死亡
// （文档化差异，§4.5），新 token 钉死目标租户。
func TestSwitchTenantJWTNoRevocation(t *testing.T) {
	ctx := context.Background()
	svc, _, _ := newTenantEngine(t, localiam.Config{
		TokenMode: localiam.TokenModeJWT, JWTSecret: "s", TokenTTL: time.Hour,
	})
	e := svc.(api.EIAMService)
	for _, tc := range []string{"acme", "beta"} {
		if _, err := e.CreateTenant(ctx, &api.TenantRequest{Code: tc}); err != nil {
			t.Fatalf("create %s: %v", tc, err)
		}
	}
	if _, err := svc.Register(ctx, &api.RegisterRequest{Identifier: "jswitch", Password: "pass123"}); err != nil {
		t.Fatalf("register: %v", err)
	}
	for _, tc := range []string{"acme", "beta"} {
		if _, err := e.EnsureMember(ctx, &api.EnsureMemberRequest{Identifier: "jswitch", TenantCode: tc}); err != nil {
			t.Fatalf("ensure %s: %v", tc, err)
		}
	}
	sess, err := svc.Login(ctx, &api.LoginRequest{Identifier: "jswitch", Password: "pass123", TenantCode: "acme"})
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	next, err := e.SwitchTenant(ctx, sess.Token, "beta")
	if err != nil || next.Principal.TenantCode != "beta" {
		t.Fatalf("switch: sess=%+v err=%v", next, err)
	}
	// jwt 无吊销：旧 token 仍有效，租户上下文仍是旧的。
	p, err := svc.Verify(ctx, sess.Token)
	if err != nil || p.TenantCode != "acme" {
		t.Fatalf("old jwt token: p=%+v err=%v", p, err)
	}
}

// TestJWTTenantClaims：jwt 模式登录的租户/分层经自定义 claims 往返（§4.5）。
func TestJWTTenantClaims(t *testing.T) {
	ctx := context.Background()
	svc, _, _ := newTenantEngine(t, localiam.Config{
		TokenMode: localiam.TokenModeJWT, JWTSecret: "s", TokenTTL: time.Hour,
	})
	ensureTenant(t, svc, ctx, "acme", "Acme", "jwtuser", "pass123")
	sess, err := svc.Login(ctx, &api.LoginRequest{Identifier: "jwtuser", Password: "pass123"})
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	if sess.Principal.TenantCode != "acme" || sess.Principal.Tier != "enterprise" {
		t.Fatalf("jwt session = %+v", sess.Principal)
	}
	p, err := svc.Verify(ctx, sess.Token)
	if err != nil || p.TenantCode != "acme" || p.Tier != "enterprise" {
		t.Fatalf("jwt verify: p=%+v err=%v", p, err)
	}
	// 内核账号（空上下文）经 jwt 往返不带 EIAM claims。
	if _, err := svc.Register(ctx, &api.RegisterRequest{Identifier: "plain", Password: "pass123"}); err != nil {
		t.Fatalf("register plain: %v", err)
	}
	ps, err := svc.Login(ctx, &api.LoginRequest{Identifier: "plain", Password: "pass123"})
	if err != nil {
		t.Fatalf("login plain: %v", err)
	}
	if p, err := svc.Verify(ctx, ps.Token); err != nil || p.TenantCode != "" || p.Tier != "" {
		t.Fatalf("plain jwt verify: p=%+v err=%v", p, err)
	}
}

// ---- ListTenantOptions / ListMembers ----

func TestListTenantOptions(t *testing.T) {
	ctx := context.Background()
	svc, _, _ := newTenantEngine(t, localiam.Config{TokenTTL: time.Hour})
	e := svc.(api.EIAMService)
	m := ensureTenant(t, svc, ctx, "acme", "Acme", "lister", "pass123")
	if _, err := e.CreateTenant(ctx, &api.TenantRequest{Code: "beta", Name: "Beta"}); err != nil {
		t.Fatalf("create beta: %v", err)
	}
	if _, err := e.EnsureMember(ctx, &api.EnsureMemberRequest{Identifier: "lister", TenantCode: "beta"}); err != nil {
		t.Fatalf("ensure beta: %v", err)
	}
	refs, err := e.ListTenantOptions(ctx, "lister")
	if err != nil || len(refs) != 2 {
		t.Fatalf("options: %+v err=%v", refs, err)
	}
	// 未知 identifier → 空列表（不泄露存在性）。
	refs, err = e.ListTenantOptions(ctx, "ghost")
	if err != nil || len(refs) != 0 {
		t.Fatalf("unknown options: %+v err=%v", refs, err)
	}
	// 空 identifier → 400。
	if _, err := e.ListTenantOptions(ctx, ""); statusCodes(err) != 400 {
		t.Fatalf("empty identifier = %v, want 400", err)
	}
	_ = m
}

func TestListMembersPagination(t *testing.T) {
	ctx := context.Background()
	svc, _, _ := newTenantEngine(t, localiam.Config{TokenTTL: time.Hour})
	e := svc.(api.EIAMService)
	if _, err := e.CreateTenant(ctx, &api.TenantRequest{Code: "acme"}); err != nil {
		t.Fatalf("create: %v", err)
	}
	for i := 0; i < 5; i++ {
		ident := "mem-" + string(rune('a'+i))
		if _, err := e.EnsureMember(ctx, &api.EnsureMemberRequest{Identifier: ident, TenantCode: "acme"}); err != nil {
			t.Fatalf("ensure %s: %v", ident, err)
		}
	}
	page, err := e.ListMembers(ctx, "acme", 2, 2)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if page.Page.Total != 5 || page.Page.Pages != 3 || page.Page.Current != 2 ||
		page.Page.Size != 2 || len(page.Members) != 2 {
		t.Fatalf("page = %+v", page)
	}
	// 越界归一：page<1 → 1；size 缺省 20。
	p1, err := e.ListMembers(ctx, "acme", 0, 0)
	if err != nil || p1.Page.Current != 1 || p1.Page.Size != 20 || p1.Page.Total != 5 {
		t.Fatalf("normalized page = %+v err=%v", p1.Page, err)
	}
	if _, err := e.ListMembers(ctx, "", 1, 20); statusCodes(err) != 400 {
		t.Fatalf("empty tenant = %v, want 400", err)
	}
}

// ---- PendingTokenStore 语义 ----

func TestPendingTokenStoreSemantics(t *testing.T) {
	ctx := context.Background()
	db := newEIAMDB(t)
	s := localiam.NewGormPendingTokenStore(db)
	tok, err := s.Issue(ctx, api.PendingKindTenantSelection, []byte(`{"identity_id":"x"}`), 5*time.Minute)
	if err != nil || tok == "" {
		t.Fatalf("issue: %v", err)
	}
	kind, payload, err := s.Consume(ctx, tok)
	if err != nil || kind != api.PendingKindTenantSelection || string(payload) != `{"identity_id":"x"}` {
		t.Fatalf("consume: kind=%q payload=%s err=%v", kind, payload, err)
	}
	// 消费即焚：二次消费 → 404。
	if _, _, err := s.Consume(ctx, tok); statusCodes(err) != 404 {
		t.Fatalf("double consume = %v, want 404", err)
	}
	// 过期 → 404（行顺带清理）。
	tok2, _ := s.Issue(ctx, api.PendingKindTenantSelection, []byte(`{}`), 5*time.Minute)
	if err := db.Model(&localiam.PendingTokenModel{}).Where("token = ?", tok2).
		Update("expires_at", time.Now().Add(-time.Minute)).Error; err != nil {
		t.Fatalf("expire row: %v", err)
	}
	if _, _, err := s.Consume(ctx, tok2); statusCodes(err) != 404 {
		t.Fatalf("expired consume = %v, want 404", err)
	}
	var n int64
	db.Model(&localiam.PendingTokenModel{}).Count(&n)
	if n != 0 {
		t.Fatalf("pending rows after consume/expire = %d, want 0", n)
	}
}
