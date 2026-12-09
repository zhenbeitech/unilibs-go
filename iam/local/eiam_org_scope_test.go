package local_test

// EIAM 批次二测试：组织架构（邻接树 + 成员挂载）、角色数据范围（登录冻结）、
// tier 化登录（收紧口径）。复用 engine_test.go 的 newEngine/statusCodes 与
// eiam_tenant_test.go 的助手（同包），不改动既有测试文件。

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

// newOrgDB 在批次一的库上补 org / 角色范围三表。
func newOrgDB(t *testing.T) *gorm.DB {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	if err := db.AutoMigrate(&localiam.IdentityModel{}, &localiam.SessionModel{}, &localiam.RoleAssignmentModel{},
		&localiam.LoginFailureModel{}, &localiam.TenantModel{}, &localiam.MemberModel{}, &localiam.PendingTokenModel{},
		&localiam.OrgModel{}, &localiam.OrgMemberModel{}, &localiam.RoleScopeModel{}); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return db
}

// newFullEngine 构造全量装配引擎（租户 + 角色 + 数据范围 + org 域）。
func newFullEngine(t *testing.T, cfg localiam.Config) (api.Service, *localiam.GormIdentityStore, *gorm.DB) {
	t.Helper()
	db := newOrgDB(t)
	svc, store := newEngine(t, db, cfg,
		localiam.WithTenants(localiam.NewGormTenantStore(db), localiam.NewGormMemberStore(db),
			localiam.NewGormPendingTokenStore(db)),
		localiam.WithRoles(localiam.NewGormRoleStore(db)),
		localiam.WithRoleScopes(localiam.NewGormRoleScopeStore(db)),
		localiam.WithOrgs(&localiam.OrgStores{Orgs: localiam.NewGormOrgStore(db),
			Members: localiam.NewGormOrgMemberStore(db)}),
	)
	return svc, store, db
}

// setupEmployee 建租户（幂等，容忍已存在）+ 带口令员工（挂角色 roleName）。
func setupEmployee(t *testing.T, svc api.Service, ctx context.Context, tenant, identifier, roleName string) (identityID string) {
	t.Helper()
	e := svc.(api.EIAMService)
	if _, err := e.CreateTenant(ctx, &api.TenantRequest{Code: tenant}); err != nil && statusCodes(err) != 409 {
		t.Fatalf("create tenant: %v", err)
	}
	if _, err := svc.Register(ctx, &api.RegisterRequest{Identifier: identifier, Password: "pass123"}); err != nil {
		t.Fatalf("register: %v", err)
	}
	m, err := e.EnsureMember(ctx, &api.EnsureMemberRequest{Identifier: identifier, TenantCode: tenant})
	if err != nil {
		t.Fatalf("ensure member: %v", err)
	}
	if roleName != "" {
		if err := svc.AssignRoles(ctx, m.IdentityID, []string{roleName}); err != nil {
			t.Fatalf("assign role: %v", err)
		}
	}
	return m.IdentityID
}

// ---- 角色数据范围：store 语义与登录冻结 ----

func TestRoleScopeStoreSemantics(t *testing.T) {
	ctx := context.Background()
	db := newOrgDB(t)
	s := localiam.NewGormRoleScopeStore(db)
	if err := s.Set(ctx, "sales", &api.RoleScope{Scope: api.DataScopeDeptAndSub}); err != nil {
		t.Fatalf("set: %v", err)
	}
	got, err := s.Get(ctx, "sales")
	if err != nil || got.Scope != api.DataScopeDeptAndSub {
		t.Fatalf("get: %+v err=%v", got, err)
	}
	if _, err := s.Get(ctx, "ghost"); statusCodes(err) != 404 {
		t.Fatalf("get missing = %v, want 404", err)
	}
	// nil 清除配置（回到缺省 all → Effective 兜底）。
	if err := s.Set(ctx, "sales", nil); err != nil {
		t.Fatalf("clear: %v", err)
	}
	if _, err := s.Get(ctx, "sales"); statusCodes(err) != 404 {
		t.Fatalf("cleared get = %v, want 404", err)
	}
	// Effective：空角色集 → all；任一角色无配置 → all；聚合取最宽。
	if sc, err := s.Effective(ctx, nil); err != nil || sc.Scope != api.DataScopeAll {
		t.Fatalf("effective empty = %+v err=%v", sc, err)
	}
	_ = s.Set(ctx, "narrow", &api.RoleScope{Scope: api.DataScopeSelf})
	if sc, err := s.Effective(ctx, []string{"narrow", "no-config"}); err != nil || sc.Scope != api.DataScopeAll {
		t.Fatalf("effective with unconfigured role = %+v err=%v", sc, err)
	}
	_ = s.Set(ctx, "wide", &api.RoleScope{Scope: api.DataScopeDeptAndSub})
	if sc, err := s.Effective(ctx, []string{"narrow", "wide"}); err != nil || sc.Scope != api.DataScopeDeptAndSub {
		t.Fatalf("effective aggregate = %+v err=%v", sc, err)
	}
	// custom 并集。
	_ = s.Set(ctx, "c1", &api.RoleScope{Scope: api.DataScopeCustom, OrgIDs: []string{"o1"}})
	_ = s.Set(ctx, "c2", &api.RoleScope{Scope: api.DataScopeCustom, OrgIDs: []string{"o2"}})
	sc, err := s.Effective(ctx, []string{"c1", "c2"})
	if err != nil || sc.Scope != api.DataScopeCustom || len(sc.OrgIDs) != 2 {
		t.Fatalf("effective custom union = %+v err=%v", sc, err)
	}
}

// TestSetRoleScopeValidation 入网严格校验：未知值 → 400；custom 缺 OrgIDs → 400；
// 非 custom 的 OrgIDs 落库丢弃。
func TestSetRoleScopeValidation(t *testing.T) {
	ctx := context.Background()
	svc, _, _ := newFullEngine(t, localiam.Config{TokenTTL: time.Hour})
	e := svc.(api.EIAMService)
	if err := e.SetRoleScope(ctx, "r", &api.RoleScope{Scope: "bogus"}); statusCodes(err) != 400 {
		t.Fatalf("bogus scope = %v, want 400", err)
	}
	if err := e.SetRoleScope(ctx, "r", &api.RoleScope{Scope: api.DataScopeCustom}); statusCodes(err) != 400 {
		t.Fatalf("custom without orgs = %v, want 400", err)
	}
	if err := e.SetRoleScope(ctx, "", nil); statusCodes(err) != 400 {
		t.Fatalf("empty role = %v, want 400", err)
	}
	if err := e.SetRoleScope(ctx, "r", &api.RoleScope{Scope: api.DataScopeSelf, OrgIDs: []string{"x"}}); err != nil {
		t.Fatalf("set self: %v", err)
	}
	got, err := e.GetRoleScope(ctx, "r")
	if err != nil || got.Scope != api.DataScopeSelf || len(got.OrgIDs) != 0 {
		t.Fatalf("non-custom orgids not dropped: %+v err=%v", got, err)
	}
	if _, err := e.GetRoleScope(ctx, "ghost"); statusCodes(err) != 404 {
		t.Fatalf("get missing = %v, want 404", err)
	}
}

// TestLoginFreezesDataScope 登录冻结：租户会话冻结 Effective(角色集)；
// 无租户会话（内核/平台）恒空 = all；未装配恒空。
func TestLoginFreezesDataScope(t *testing.T) {
	ctx := context.Background()
	svc, _, _ := newFullEngine(t, localiam.Config{TokenTTL: time.Hour})
	e := svc.(api.EIAMService)
	setupEmployee(t, svc, ctx, "acme", "emp@ac.me", "sales")
	if err := e.SetRoleScope(ctx, "sales", &api.RoleScope{Scope: api.DataScopeDeptAndSub}); err != nil {
		t.Fatalf("set scope: %v", err)
	}
	sess, err := svc.Login(ctx, &api.LoginRequest{Identifier: "emp@ac.me", Password: "pass123"})
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	if sess.Principal.DataScope != api.DataScopeDeptAndSub {
		t.Fatalf("frozen scope = %q, want dept_and_sub", sess.Principal.DataScope)
	}
	if p, err := svc.Verify(ctx, sess.Token); err != nil || p.DataScope != api.DataScopeDeptAndSub {
		t.Fatalf("verify scope: p=%+v err=%v", p, err)
	}
	// 无角色 → all 兜底（空串语义）。
	setupEmployee(t, svc, ctx, "acme", "norole", "")
	sess2, _ := svc.Login(ctx, &api.LoginRequest{Identifier: "norole", Password: "pass123"})
	if api.NormalizeDataScope(sess2.Principal.DataScope) != api.DataScopeAll {
		t.Fatalf("no-role scope = %q, want all 语义", sess2.Principal.DataScope)
	}
	// 内核账号（无租户）即使有角色范围也恒空（§2.3：其余层级一律空串）。
	if _, err := svc.Register(ctx, &api.RegisterRequest{Identifier: "consumer", Password: "pass123"}); err != nil {
		t.Fatalf("register: %v", err)
	}
	cons, _ := svc.Get(ctx, mustID(t, svc, ctx, "consumer"))
	_ = svc.AssignRoles(ctx, cons.ID, []string{"sales"})
	sess3, _ := svc.Login(ctx, &api.LoginRequest{Identifier: "consumer", Password: "pass123"})
	if sess3.Principal.DataScope != "" || sess3.Principal.TenantCode != "" {
		t.Fatalf("kernel session scope/tenant = %q/%q, want empty", sess3.Principal.DataScope, sess3.Principal.TenantCode)
	}
	// 未装配 RoleScopeStore 的引擎：即使角色有配置也恒空。
	db2 := newOrgDB(t)
	svc2, _ := newEngine(t, db2, localiam.Config{TokenTTL: time.Hour},
		localiam.WithTenants(localiam.NewGormTenantStore(db2), localiam.NewGormMemberStore(db2), localiam.NewGormPendingTokenStore(db2)),
		localiam.WithRoles(localiam.NewGormRoleStore(db2)))
	setupEmployee(t, svc2, ctx, "acme", "emp2", "sales")
	sess4, err := svc2.Login(ctx, &api.LoginRequest{Identifier: "emp2", Password: "pass123"})
	if err != nil || sess4.Principal.DataScope != "" {
		t.Fatalf("unassembled scope: sess=%+v err=%v", sess4.Principal, err)
	}
}

func mustID(t *testing.T, svc api.Service, ctx context.Context, identifier string) string {
	t.Helper()
	id, err := svc.GetByIdentifier(ctx, identifier)
	if err != nil {
		t.Fatalf("get by identifier: %v", err)
	}
	return id.ID
}

// TestJWTDataScopeClaim jwt 载体的 data_scope claim 往返（§4.5）。
func TestJWTDataScopeClaim(t *testing.T) {
	ctx := context.Background()
	svc, _, _ := newFullEngine(t, localiam.Config{
		TokenMode: localiam.TokenModeJWT, JWTSecret: "s", TokenTTL: time.Hour,
	})
	e := svc.(api.EIAMService)
	setupEmployee(t, svc, ctx, "acme", "jwt-emp", "ops")
	if err := e.SetRoleScope(ctx, "ops", &api.RoleScope{Scope: api.DataScopeDeptOnly}); err != nil {
		t.Fatalf("set scope: %v", err)
	}
	sess, err := svc.Login(ctx, &api.LoginRequest{Identifier: "jwt-emp", Password: "pass123"})
	if err != nil || sess.Principal.DataScope != api.DataScopeDeptOnly {
		t.Fatalf("login: sess=%+v err=%v", sess.Principal, err)
	}
	if p, err := svc.Verify(ctx, sess.Token); err != nil || p.DataScope != api.DataScopeDeptOnly ||
		p.TenantCode != "acme" || p.Tier != "enterprise" {
		t.Fatalf("jwt verify: p=%+v err=%v", p, err)
	}
}

// ---- LoginInTier（tier 判定，收紧口径防 fail-open）----

func TestLoginInTier(t *testing.T) {
	ctx := context.Background()
	svc, _, _ := newFullEngine(t, localiam.Config{TokenTTL: time.Hour})
	e := svc.(api.EIAMService)
	setupEmployee(t, svc, ctx, "acme", "tier-emp", "")
	if _, err := svc.Register(ctx, &api.RegisterRequest{Identifier: "plain-user", Password: "pass123"}); err != nil {
		t.Fatalf("register: %v", err)
	}

	// 企业账号 @ enterprise 端点：会话 tier 取端点隐含值，租户钉死。
	sess, err := e.LoginInTier(ctx, &api.TieredLoginRequest{
		LoginRequest: api.LoginRequest{Identifier: "tier-emp", Password: "pass123"},
		Tier:         string(api.TierEnterprise),
	})
	if err != nil {
		t.Fatalf("login in enterprise tier: %v", err)
	}
	if sess.Principal.Tier != string(api.TierEnterprise) || sess.Principal.TenantCode != "acme" {
		t.Fatalf("tiered session = tier:%q tenant:%q", sess.Principal.Tier, sess.Principal.TenantCode)
	}
	// 企业账号 @ platform / workspace 端点 → 403（层级不匹配）。
	for _, tier := range []string{string(api.TierPlatform), string(api.TierWorkspace)} {
		if _, err := e.LoginInTier(ctx, &api.TieredLoginRequest{
			LoginRequest: api.LoginRequest{Identifier: "tier-emp", Password: "pass123"}, Tier: tier,
		}); statusCodes(err) != 403 {
			t.Fatalf("enterprise @ %s = %v, want 403", tier, err)
		}
		// tier 校验先于密码：错误密码 + 错误层级同样是 403（无密码反馈面）。
		if _, err := e.LoginInTier(ctx, &api.TieredLoginRequest{
			LoginRequest: api.LoginRequest{Identifier: "tier-emp", Password: "wrong"}, Tier: tier,
		}); statusCodes(err) != 403 {
			t.Fatalf("tier check must precede password: %v", err)
		}
	}
	// 空分层账号 @ platform → 403（设计强制项：platform 绝不向空分层账号开口）。
	if _, err := e.LoginInTier(ctx, &api.TieredLoginRequest{
		LoginRequest: api.LoginRequest{Identifier: "plain-user", Password: "pass123"},
		Tier:         string(api.TierPlatform),
	}); statusCodes(err) != 403 {
		t.Fatalf("untiered @ platform = %v, want 403", err)
	}
	if _, err := e.LoginInTier(ctx, &api.TieredLoginRequest{
		LoginRequest: api.LoginRequest{Identifier: "plain-user", Password: "pass123"},
		Tier:         string(api.TierEnterprise),
	}); statusCodes(err) != 403 {
		t.Fatalf("untiered @ enterprise = %v, want 403", err)
	}
	// 空分层账号 @ user 端点：放行，会话 tier = user，无租户（内核语义）。
	sess2, err := e.LoginInTier(ctx, &api.TieredLoginRequest{
		LoginRequest: api.LoginRequest{Identifier: "plain-user", Password: "pass123"},
		Tier:         string(api.TierUser),
	})
	if err != nil || sess2.Principal.Tier != string(api.TierUser) || sess2.Principal.TenantCode != "" {
		t.Fatalf("untiered @ user: sess=%+v err=%v", sess2.Principal, err)
	}
	// 企业账号 @ user 端点：不校验 backend_tier（分层账号可进 C 端），会话
	// tier=user；多租户门仍按身份行 backend_tier 判定（员工归属）→ 钉死租户。
	sess3, err := e.LoginInTier(ctx, &api.TieredLoginRequest{
		LoginRequest: api.LoginRequest{Identifier: "tier-emp", Password: "pass123"},
		Tier:         string(api.TierUser),
	})
	if err != nil || sess3.Principal.Tier != string(api.TierUser) || sess3.Principal.TenantCode != "acme" {
		t.Fatalf("enterprise @ user: sess=%+v err=%v", sess3.Principal, err)
	}
	// 不带 tier ≡ Login：会话 tier 回落 backend_tier。
	sess4, err := e.LoginInTier(ctx, &api.TieredLoginRequest{
		LoginRequest: api.LoginRequest{Identifier: "tier-emp", Password: "pass123"},
	})
	if err != nil || sess4.Principal.Tier != "enterprise" {
		t.Fatalf("tierless ≡ login: sess=%+v err=%v", sess4.Principal, err)
	}
	// 未知 tier → 400；错误密码 → 401；未知标识 → 401；空请求 → 400。
	if _, err := e.LoginInTier(ctx, &api.TieredLoginRequest{
		LoginRequest: api.LoginRequest{Identifier: "tier-emp", Password: "pass123"}, Tier: "root",
	}); statusCodes(err) != 400 {
		t.Fatalf("unknown tier = %v, want 400", err)
	}
	if _, err := e.LoginInTier(ctx, &api.TieredLoginRequest{
		LoginRequest: api.LoginRequest{Identifier: "tier-emp", Password: "wrong"},
		Tier:         string(api.TierEnterprise),
	}); statusCodes(err) != 401 {
		t.Fatalf("wrong password = %v, want 401", err)
	}
	if _, err := e.LoginInTier(ctx, &api.TieredLoginRequest{
		LoginRequest: api.LoginRequest{Identifier: "ghost", Password: "pass123"},
		Tier:         string(api.TierEnterprise),
	}); statusCodes(err) != 401 {
		t.Fatalf("unknown identifier = %v, want 401", err)
	}
	if _, err := e.LoginInTier(ctx, nil); statusCodes(err) != 400 {
		t.Fatalf("nil req = %v, want 400", err)
	}
}

// TestLoginInTierTenantGateAndScope 多成员 + tier 端点：hint/PendingError 与
// 数据范围冻结与 Login 同款。
func TestLoginInTierTenantGateAndScope(t *testing.T) {
	ctx := context.Background()
	svc, _, _ := newFullEngine(t, localiam.Config{TokenTTL: time.Hour})
	e := svc.(api.EIAMService)
	id := setupEmployee(t, svc, ctx, "acme", "multi-tier", "sales")
	if _, err := e.CreateTenant(ctx, &api.TenantRequest{Code: "beta"}); err != nil {
		t.Fatalf("create beta: %v", err)
	}
	if _, err := e.EnsureMember(ctx, &api.EnsureMemberRequest{Identifier: "multi-tier", TenantCode: "beta"}); err != nil {
		t.Fatalf("ensure beta: %v", err)
	}
	if err := e.SetRoleScope(ctx, "sales", &api.RoleScope{Scope: api.DataScopeDeptOnly}); err != nil {
		t.Fatalf("set scope: %v", err)
	}
	// 多成员无 hint → PendingError（候选集不按 tier 过滤）。
	_, err := e.LoginInTier(ctx, &api.TieredLoginRequest{
		LoginRequest: api.LoginRequest{Identifier: "multi-tier", Password: "pass123"},
		Tier:         string(api.TierEnterprise),
	})
	var pending *api.PendingError
	if !errors.As(err, &pending) || pending.Kind != api.PendingTenantSelection || len(pending.AvailableTenants) != 2 {
		t.Fatalf("tiered multi-member = %v, want pending with 2 candidates", err)
	}
	// hint 命中 → 静默进入 + 冻结数据范围。
	sess, err := e.LoginInTier(ctx, &api.TieredLoginRequest{
		LoginRequest: api.LoginRequest{Identifier: "multi-tier", Password: "pass123", TenantCode: "beta"},
		Tier:         string(api.TierEnterprise),
	})
	if err != nil || sess.Principal.TenantCode != "beta" || sess.Principal.DataScope != api.DataScopeDeptOnly {
		t.Fatalf("tiered hint login: sess=%+v err=%v", sess.Principal, err)
	}
	_ = id
}

// ---- 组织架构：树守卫与成员挂载 ----

func TestOrgServiceTreeGuards(t *testing.T) {
	ctx := context.Background()
	svc, _, _ := newFullEngine(t, localiam.Config{TokenTTL: time.Hour})
	o := svc.(api.OrgService)
	e := svc.(api.EIAMService)
	if _, err := e.CreateTenant(ctx, &api.TenantRequest{Code: "acme"}); err != nil {
		t.Fatalf("create tenant: %v", err)
	}
	if _, err := e.CreateTenant(ctx, &api.TenantRequest{Code: "other"}); err != nil {
		t.Fatalf("create other tenant: %v", err)
	}

	root, err := o.CreateOrg(ctx, &api.OrgRequest{TenantCode: "acme", Name: "总部"})
	if err != nil || root.Status != api.OrgStatusActive {
		t.Fatalf("create root: %+v err=%v", root, err)
	}
	child, err := o.CreateOrg(ctx, &api.OrgRequest{TenantCode: "acme", ParentID: root.ID, Name: "研发"})
	if err != nil {
		t.Fatalf("create child: %v", err)
	}
	// 父缺 → 400；跨租户父 → 400；同父同名 → 409；不同分支同名 OK。
	if _, err := o.CreateOrg(ctx, &api.OrgRequest{TenantCode: "acme", ParentID: "ghost", Name: "X"}); statusCodes(err) != 400 {
		t.Fatalf("missing parent = %v, want 400", err)
	}
	otherRoot, _ := o.CreateOrg(ctx, &api.OrgRequest{TenantCode: "other", Name: "别家"})
	if _, err := o.CreateOrg(ctx, &api.OrgRequest{TenantCode: "acme", ParentID: otherRoot.ID, Name: "X"}); statusCodes(err) != 400 {
		t.Fatalf("cross-tenant parent = %v, want 400", err)
	}
	if _, err := o.CreateOrg(ctx, &api.OrgRequest{TenantCode: "acme", ParentID: root.ID, Name: "研发"}); statusCodes(err) != 409 {
		t.Fatalf("sibling same name = %v, want 409", err)
	}
	if _, err := o.CreateOrg(ctx, &api.OrgRequest{TenantCode: "acme", Name: "研发"}); err != nil {
		t.Fatalf("different branch same name: %v", err)
	}
	if _, err := o.CreateOrg(ctx, &api.OrgRequest{TenantCode: "acme"}); statusCodes(err) != 400 {
		t.Fatalf("missing name = %v, want 400", err)
	}

	// 更新白名单：改名落入同父同名域 → 409；非法状态 → 400；空名 → 400。
	newName := "研发二部"
	if _, err := o.UpdateOrg(ctx, child.ID, &api.OrgUpdate{Name: &newName}); err != nil {
		t.Fatalf("rename: %v", err)
	}
	if _, err := o.UpdateOrg(ctx, child.ID, &api.OrgUpdate{Name: &newName}); err != nil {
		t.Fatalf("idempotent rename: %v", err)
	}
	sibling, err := o.CreateOrg(ctx, &api.OrgRequest{TenantCode: "acme", ParentID: root.ID, Name: "测试"})
	if err != nil {
		t.Fatalf("create sibling: %v", err)
	}
	_ = sibling
	// 同父（root 下）改名撞 sibling 名 → 409；父级名（总部，在根域）不构成冲突。
	if _, err := o.UpdateOrg(ctx, child.ID, &api.OrgUpdate{Name: strPtr("测试")}); statusCodes(err) != 409 {
		t.Fatalf("rename into sibling name = %v, want 409", err)
	}
	if _, err := o.UpdateOrg(ctx, child.ID, &api.OrgUpdate{Name: strPtr("总部")}); err != nil {
		t.Fatalf("rename to parent-level name must not conflict (different parent domain): %v", err)
	}
	if _, err := o.UpdateOrg(ctx, child.ID, &api.OrgUpdate{Status: strPtr("frozen")}); statusCodes(err) != 400 {
		t.Fatalf("invalid status = %v, want 400", err)
	}
	if _, err := o.UpdateOrg(ctx, child.ID, &api.OrgUpdate{Name: strPtr("")}); statusCodes(err) != 400 {
		t.Fatalf("empty name = %v, want 400", err)
	}
	sort := 5
	if _, err := o.UpdateOrg(ctx, child.ID, &api.OrgUpdate{SortOrder: &sort}); err != nil {
		t.Fatalf("sort order: %v", err)
	}
	if _, err := o.UpdateOrg(ctx, "ghost", &api.OrgUpdate{}); statusCodes(err) != 404 {
		t.Fatalf("update missing = %v, want 404", err)
	}

	// 移动：移到别家根下 OK；移到自身/自身子树（含根移到自己的子孙下）→ 400；
	// 跨租户新父 → 400；目标父下同名 → 409。
	leaf, _ := o.CreateOrg(ctx, &api.OrgRequest{TenantCode: "acme", ParentID: child.ID, Name: "后端"})
	otherRoot2, _ := o.CreateOrg(ctx, &api.OrgRequest{TenantCode: "acme", Name: "分公司"})
	if _, err := o.MoveOrg(ctx, leaf.ID, otherRoot2.ID); err != nil {
		t.Fatalf("move ok: %v", err)
	}
	if _, err := o.MoveOrg(ctx, root.ID, child.ID); statusCodes(err) != 400 {
		t.Fatalf("move into own subtree = %v, want 400", err)
	}
	deep, _ := o.CreateOrg(ctx, &api.OrgRequest{TenantCode: "acme", ParentID: child.ID, Name: "深处"})
	if _, err := o.MoveOrg(ctx, root.ID, deep.ID); statusCodes(err) != 400 {
		t.Fatalf("root into own descendant = %v, want 400", err)
	}
	if _, err := o.MoveOrg(ctx, root.ID, root.ID); statusCodes(err) != 400 {
		t.Fatalf("move to self = %v, want 400", err)
	}
	if _, err := o.MoveOrg(ctx, child.ID, otherRoot.ID); statusCodes(err) != 400 {
		t.Fatalf("cross-tenant move = %v, want 400", err)
	}
	if _, err := o.CreateOrg(ctx, &api.OrgRequest{TenantCode: "acme", ParentID: root.ID, Name: "后端"}); err != nil {
		t.Fatalf("create dup-name under root: %v", err)
	}
	if _, err := o.MoveOrg(ctx, leaf.ID, root.ID); statusCodes(err) != 409 {
		t.Fatalf("move into same-name sibling = %v, want 409", err)
	}
	// 移回根（空父）可行。
	if _, err := o.MoveOrg(ctx, leaf.ID, ""); err != nil {
		t.Fatalf("move to root: %v", err)
	}

	// 删除：有子 → 409；有成员 → 409；叶子 → OK。
	if err := o.DeleteOrg(ctx, child.ID); statusCodes(err) != 409 {
		t.Fatalf("delete with children = %v, want 409", err)
	}
	if err := o.DeleteOrg(ctx, "ghost"); statusCodes(err) != 404 {
		t.Fatalf("delete missing = %v, want 404", err)
	}
	// ListOrgs 平铺。
	list, err := o.ListOrgs(ctx, "acme")
	if err != nil || len(list) < 4 {
		t.Fatalf("list: n=%d err=%v", len(list), err)
	}
	if _, err := o.ListOrgs(ctx, ""); statusCodes(err) != 400 {
		t.Fatalf("empty tenant list = %v, want 400", err)
	}
}

func strPtr(s string) *string { return &s }

func TestOrgMemberMounting(t *testing.T) {
	ctx := context.Background()
	svc, _, _ := newFullEngine(t, localiam.Config{TokenTTL: time.Hour})
	o := svc.(api.OrgService)
	e := svc.(api.EIAMService)
	if _, err := e.CreateTenant(ctx, &api.TenantRequest{Code: "acme"}); err != nil {
		t.Fatalf("create tenant: %v", err)
	}
	if _, err := e.CreateTenant(ctx, &api.TenantRequest{Code: "other"}); err != nil {
		t.Fatalf("create other: %v", err)
	}
	org, err := o.CreateOrg(ctx, &api.OrgRequest{TenantCode: "acme", Name: "研发"})
	if err != nil {
		t.Fatalf("create org: %v", err)
	}
	acmeEmp := setupEmployee(t, svc, ctx, "acme", "emp-a", "")
	otherEmp := setupEmployee(t, svc, ctx, "other", "emp-b", "")

	// 跨租户挂人 → 400；节点不存在 → 404；非成员（未挂 membership）→ 400。
	if err := o.SetOrgMembers(ctx, org.ID, []string{otherEmp}); statusCodes(err) != 400 {
		t.Fatalf("cross-tenant mount = %v, want 400", err)
	}
	if err := o.SetOrgMembers(ctx, "ghost", []string{acmeEmp}); statusCodes(err) != 404 {
		t.Fatalf("missing org = %v, want 404", err)
	}
	if _, err := svc.Register(ctx, &api.RegisterRequest{Identifier: "stranger", Password: "pass123"}); err != nil {
		t.Fatalf("register stranger: %v", err)
	}
	if err := o.SetOrgMembers(ctx, org.ID, []string{mustID(t, svc, ctx, "stranger")}); statusCodes(err) != 400 {
		t.Fatalf("non-member mount = %v, want 400", err)
	}
	// 正常挂载 + 整体替换语义。
	if err := o.SetOrgMembers(ctx, org.ID, []string{acmeEmp}); err != nil {
		t.Fatalf("mount: %v", err)
	}
	members, err := o.ListOrgMembers(ctx, org.ID)
	if err != nil || len(members) != 1 || members[0].IdentityID != acmeEmp || !members[0].Active {
		t.Fatalf("members: %+v err=%v", members, err)
	}
	if err := o.SetOrgMembers(ctx, org.ID, nil); err != nil {
		t.Fatalf("clear: %v", err)
	}
	if members, _ := o.ListOrgMembers(ctx, org.ID); len(members) != 0 {
		t.Fatalf("after clear: %+v", members)
	}
	// 有成员的节点不可删（409），清空后可删。
	if err := o.SetOrgMembers(ctx, org.ID, []string{acmeEmp}); err != nil {
		t.Fatalf("remount: %v", err)
	}
	if err := o.DeleteOrg(ctx, org.ID); statusCodes(err) != 409 {
		t.Fatalf("delete with members = %v, want 409", err)
	}
	_ = o.SetOrgMembers(ctx, org.ID, nil)
	if err := o.DeleteOrg(ctx, org.ID); err != nil {
		t.Fatalf("delete after clear: %v", err)
	}
}

// ---- OrgDataScopeResolver 可见性 ----

func TestOrgDataScopeResolver(t *testing.T) {
	ctx := context.Background()
	svc, _, db := newFullEngine(t, localiam.Config{TokenTTL: time.Hour})
	o := svc.(api.OrgService)
	e := svc.(api.EIAMService)
	if _, err := e.CreateTenant(ctx, &api.TenantRequest{Code: "acme"}); err != nil {
		t.Fatalf("create tenant: %v", err)
	}
	if _, err := e.CreateTenant(ctx, &api.TenantRequest{Code: "other"}); err != nil {
		t.Fatalf("create other: %v", err)
	}
	mk := func(name, parent string) *api.Org {
		org, err := o.CreateOrg(ctx, &api.OrgRequest{TenantCode: "acme", Name: name, ParentID: parent})
		if err != nil {
			t.Fatalf("create org %s: %v", name, err)
		}
		return org
	}
	root := mk("总部", "")
	a := mk("A", root.ID)
	a1 := mk("A1", a.ID)
	b := mk("B", root.ID)
	b1 := mk("B1", b.ID)

	a1Emp := setupEmployee(t, svc, ctx, "acme", "in-a1", "")
	aEmp := setupEmployee(t, svc, ctx, "acme", "in-a", "")
	viewer := setupEmployee(t, svc, ctx, "acme", "viewer", "")
	b1Emp := setupEmployee(t, svc, ctx, "acme", "in-b1", "")
	otherEmp := setupEmployee(t, svc, ctx, "other", "in-other", "")
	// other 租户的同名组织与成员（隔离面）。
	otherOrg, err := o.CreateOrg(ctx, &api.OrgRequest{TenantCode: "other", Name: "B"})
	if err != nil {
		t.Fatalf("create other org: %v", err)
	}
	if err := svc.(api.OrgService).SetOrgMembers(ctx, otherOrg.ID, []string{otherEmp}); err != nil {
		t.Fatalf("mount other: %v", err)
	}
	for orgID, ids := range map[string][]string{
		a.ID: {aEmp}, a1.ID: {a1Emp}, b.ID: {viewer}, b1.ID: {b1Emp},
	} {
		if err := o.SetOrgMembers(ctx, orgID, ids); err != nil {
			t.Fatalf("mount %s: %v", orgID, err)
		}
	}

	r := localiam.NewOrgDataScopeResolver(localiam.NewGormOrgStore(db), localiam.NewGormOrgMemberStore(db))
	all := &api.RoleScope{Scope: api.DataScopeAll}
	self := &api.RoleScope{Scope: api.DataScopeSelf}

	// all / nil → nil（不过滤，严格区别于空集）。
	ids, err := r.VisibleIdentityIDs(ctx, "acme", viewer, all)
	if err != nil || ids != nil {
		t.Fatalf("all scope = %v err=%v, want nil", ids, err)
	}
	if ids, _ := r.VisibleIdentityIDs(ctx, "acme", viewer, nil); ids != nil {
		t.Fatalf("nil scope = %v, want nil", ids)
	}
	// self → [viewer]。
	if ids, _ := r.VisibleIdentityIDs(ctx, "acme", viewer, self); len(ids) != 1 || ids[0] != viewer {
		t.Fatalf("self = %v", ids)
	}
	// dept_only → 与 viewer 共享节点（B）的活跃成员。
	ids, _ = r.VisibleIdentityIDs(ctx, "acme", viewer, &api.RoleScope{Scope: api.DataScopeDeptOnly})
	if len(ids) != 1 || ids[0] != viewer {
		t.Fatalf("dept_only = %v, want [viewer]", ids)
	}
	// dept_and_sub → B + B1 子树成员。
	ids, _ = r.VisibleIdentityIDs(ctx, "acme", viewer, &api.RoleScope{Scope: api.DataScopeDeptAndSub})
	if !sameSet(ids, []string{viewer, b1Emp}) {
		t.Fatalf("dept_and_sub = %v, want [viewer,b1]", ids)
	}
	// custom [A] → A + A1 子树成员并集。
	ids, _ = r.VisibleIdentityIDs(ctx, "acme", viewer, &api.RoleScope{Scope: api.DataScopeCustom, OrgIDs: []string{a.ID}})
	if !sameSet(ids, []string{aEmp, a1Emp}) {
		t.Fatalf("custom = %v, want [a,a1]", ids)
	}
	// custom 多节点并集。
	ids, _ = r.VisibleIdentityIDs(ctx, "acme", viewer, &api.RoleScope{Scope: api.DataScopeCustom, OrgIDs: []string{a.ID, b1.ID}})
	if !sameSet(ids, []string{aEmp, a1Emp, b1Emp}) {
		t.Fatalf("custom multi = %v", ids)
	}
	// 租户隔离：other 租户的 B' 成员不进可见集。
	for _, id := range ids {
		if id == otherEmp {
			t.Fatalf("cross-tenant identity leaked into visibility")
		}
	}
	// 未挂组织的 viewer：非 all 一律只见本人（含 custom，fail-closed）。
	unmounted := setupEmployee(t, svc, ctx, "acme", "unmounted", "")
	for _, scope := range []*api.RoleScope{
		{Scope: api.DataScopeDeptOnly}, {Scope: api.DataScopeDeptAndSub},
		{Scope: api.DataScopeCustom, OrgIDs: []string{a.ID}},
	} {
		ids, err = r.VisibleIdentityIDs(ctx, "acme", unmounted, scope)
		if err != nil || len(ids) != 1 || ids[0] != unmounted {
			t.Fatalf("unmounted viewer scope=%s = %v err=%v, want [self]", scope.Scope, ids, err)
		}
	}
	// 停用挂载不参与可见范围（b1 active=false → dept_and_sub 只剩 viewer）。
	if err := db.Model(&localiam.OrgMemberModel{}).
		Where("org_id = ? AND identity_id = ?", b1.ID, b1Emp).
		Update("active", false).Error; err != nil {
		t.Fatalf("deactivate mount: %v", err)
	}
	ids, _ = r.VisibleIdentityIDs(ctx, "acme", viewer, &api.RoleScope{Scope: api.DataScopeDeptAndSub})
	if !sameSet(ids, []string{viewer}) {
		t.Fatalf("after deactivate = %v, want [viewer]", ids)
	}
	// ListOrgsOfIdentity 只返回 viewer 挂载的同租户节点。
	orgStore, memberStore := localiam.NewGormOrgStore(db), localiam.NewGormOrgMemberStore(db)
	orgs, err := memberStore.ListOrgsOfIdentity(ctx, "acme", viewer)
	if err != nil || len(orgs) != 1 || orgs[0] != b.ID {
		t.Fatalf("ListOrgsOfIdentity = %v err=%v", orgs, err)
	}
	_ = orgStore
}

// TestDataScopeDeptAliasNormalization "dept" 别名（Kotlin wire 值）在 kit
// 全链路规范化为 "dept_only"：SetRoleScope 入网规范化落库（读面不出现
// "dept" 字面值）、登录冻结为 "dept_only"、OrgDataScopeResolver 收到
// "dept" 按 dept_only 执行（同节点成员集），不落只见本人的默认分支。
func TestDataScopeDeptAliasNormalization(t *testing.T) {
	ctx := context.Background()
	svc, _, db := newFullEngine(t, localiam.Config{TokenTTL: time.Hour})
	o := svc.(api.OrgService)
	e := svc.(api.EIAMService)
	if _, err := e.CreateTenant(ctx, &api.TenantRequest{Code: "acme"}); err != nil {
		t.Fatalf("create tenant: %v", err)
	}
	root, err := o.CreateOrg(ctx, &api.OrgRequest{TenantCode: "acme", Name: "总部"})
	if err != nil {
		t.Fatalf("create root: %v", err)
	}
	b, err := o.CreateOrg(ctx, &api.OrgRequest{TenantCode: "acme", Name: "B", ParentID: root.ID})
	if err != nil {
		t.Fatalf("create B: %v", err)
	}
	if _, err := o.CreateOrg(ctx, &api.OrgRequest{TenantCode: "acme", Name: "B1", ParentID: b.ID}); err != nil {
		t.Fatalf("create B1: %v", err)
	}
	viewer := setupEmployee(t, svc, ctx, "acme", "viewer", "sales")
	peer := setupEmployee(t, svc, ctx, "acme", "peer", "")
	if err := o.SetOrgMembers(ctx, b.ID, []string{viewer, peer}); err != nil {
		t.Fatalf("mount B: %v", err)
	}

	// SetRoleScope("dept") → 落库规范化，Get 回读 dept_only。
	if err := e.SetRoleScope(ctx, "sales", &api.RoleScope{Scope: "dept"}); err != nil {
		t.Fatalf("set role scope with alias: %v", err)
	}
	got, err := e.GetRoleScope(ctx, "sales")
	if err != nil || got.Scope != api.DataScopeDeptOnly {
		t.Fatalf("stored scope = %+v err=%v, want dept_only (no \"dept\" literal)", got, err)
	}

	// 登录冻结：别名配置的角色 → 会话 DataScope="dept_only"。
	sess, err := svc.Login(ctx, &api.LoginRequest{Identifier: "viewer", Password: "pass123",
		TenantCode: "acme"})
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	if sess.Principal.DataScope != api.DataScopeDeptOnly {
		t.Fatalf("frozen data scope = %q, want dept_only", sess.Principal.DataScope)
	}

	// resolver 收 "dept"：按 dept_only 执行（同节点 B 成员 [viewer,peer]）；
	// 若漏到默认分支只剩 [viewer]。
	r := localiam.NewOrgDataScopeResolver(localiam.NewGormOrgStore(db), localiam.NewGormOrgMemberStore(db))
	ids, err := r.VisibleIdentityIDs(ctx, "acme", viewer, &api.RoleScope{Scope: "dept"})
	if err != nil || !sameSet(ids, []string{viewer, peer}) {
		t.Fatalf(`VisibleIdentityIDs("dept") = %v err=%v, want [viewer,peer]`, ids, err)
	}
}

func sameSet(got, want []string) bool {
	if len(got) != len(want) {
		return false
	}
	set := map[string]bool{}
	for _, g := range got {
		set[g] = true
	}
	for _, w := range want {
		if !set[w] {
			return false
		}
	}
	return true
}

// TestOrgAndScopeNotAssembled 未装配 org/roleScopes → 501（旧路径不受影响）。
func TestOrgAndScopeNotAssembled(t *testing.T) {
	ctx := context.Background()
	svc, _ := newEngine(t, newOrgDB(t), localiam.Config{TokenTTL: time.Hour}) // 无任何 EIAM 装配
	e := svc.(api.EIAMService)
	o := svc.(api.OrgService)
	if _, err := o.CreateOrg(ctx, &api.OrgRequest{TenantCode: "acme", Name: "X"}); statusCodes(err) != 501 {
		t.Fatalf("unassembled CreateOrg = %v, want 501", err)
	}
	if _, err := o.ListOrgs(ctx, "acme"); statusCodes(err) != 501 {
		t.Fatalf("unassembled ListOrgs = %v, want 501", err)
	}
	if err := o.SetOrgMembers(ctx, "org", nil); statusCodes(err) != 501 {
		t.Fatalf("unassembled SetOrgMembers = %v, want 501", err)
	}
	if _, err := o.ListOrgMembers(ctx, "org"); statusCodes(err) != 501 {
		t.Fatalf("unassembled ListOrgMembers = %v, want 501", err)
	}
	if _, err := o.MoveOrg(ctx, "a", "b"); statusCodes(err) != 501 {
		t.Fatalf("unassembled MoveOrg = %v, want 501", err)
	}
	if err := o.DeleteOrg(ctx, "a"); statusCodes(err) != 501 {
		t.Fatalf("unassembled DeleteOrg = %v, want 501", err)
	}
	if _, err := o.UpdateOrg(ctx, "a", &api.OrgUpdate{}); statusCodes(err) != 501 {
		t.Fatalf("unassembled UpdateOrg = %v, want 501", err)
	}
	if err := e.SetRoleScope(ctx, "r", &api.RoleScope{Scope: api.DataScopeAll}); statusCodes(err) != 501 {
		t.Fatalf("unassembled SetRoleScope = %v, want 501", err)
	}
	if _, err := e.GetRoleScope(ctx, "r"); statusCodes(err) != 501 {
		t.Fatalf("unassembled GetRoleScope = %v, want 501", err)
	}
	// LoginInTier 不依赖 org/roleScopes 装配（认证面）：user 端点照常放行。
	if _, err := svc.Register(ctx, &api.RegisterRequest{Identifier: "u", Password: "pass123"}); err != nil {
		t.Fatalf("register: %v", err)
	}
	if _, err := e.LoginInTier(ctx, &api.TieredLoginRequest{
		LoginRequest: api.LoginRequest{Identifier: "u", Password: "pass123"}, Tier: string(api.TierUser),
	}); err != nil {
		t.Fatalf("tiered login without org deps: %v", err)
	}
}
