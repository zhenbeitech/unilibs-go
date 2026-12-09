package iam_test

// EIAM 批次二工厂装配测试：Deps.RoleScopeStore / Deps.Org 注入后 OrgService
// 与数据范围面激活；零值 Deps 对应方法面 501（断言恒成功不变式不变）。

import (
	"context"
	"testing"

	iam "code.zhenbei.tech/unilibs/iam"
	api "code.zhenbei.tech/unilibs/iam/api"
	localiam "code.zhenbei.tech/unilibs/iam/local"
)

func newOrgFactoryDeps(t *testing.T) iam.Deps {
	db := newSQLite(t)
	if err := db.AutoMigrate(&localiam.TenantModel{}, &localiam.MemberModel{}, &localiam.PendingTokenModel{},
		&localiam.OrgModel{}, &localiam.OrgMemberModel{}, &localiam.RoleScopeModel{},
		&localiam.RoleAssignmentModel{}); err != nil {
		t.Fatalf("migrate eiam tables: %v", err)
	}
	return iam.Deps{
		DB:                db,
		TenantStore:       localiam.NewGormTenantStore(db),
		MemberStore:       localiam.NewGormMemberStore(db),
		PendingTokenStore: localiam.NewGormPendingTokenStore(db),
		RoleScopeStore:    localiam.NewGormRoleScopeStore(db),
		Org: &localiam.OrgStores{Orgs: localiam.NewGormOrgStore(db),
			Members: localiam.NewGormOrgMemberStore(db)},
	}
}

func TestFactoryOrgAndScopeAssembled(t *testing.T) {
	ctx := context.Background()
	svc, err := iam.New(iam.Config{}, newOrgFactoryDeps(t))
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	o, ok := svc.(api.OrgService)
	if !ok {
		t.Fatalf("factory product %T does not expose api.OrgService", svc)
	}
	org, err := o.CreateOrg(ctx, &api.OrgRequest{TenantCode: "acme", Name: "总部"})
	if err != nil || org.Name != "总部" {
		t.Fatalf("CreateOrg: %+v err=%v", org, err)
	}
	if _, err := o.ListOrgs(ctx, "acme"); err != nil {
		t.Fatalf("ListOrgs: %v", err)
	}
	e := svc.(api.EIAMService)
	if err := e.SetRoleScope(ctx, "sales", &api.RoleScope{Scope: api.DataScopeDeptOnly}); err != nil {
		t.Fatalf("SetRoleScope: %v", err)
	}
	sc, err := e.GetRoleScope(ctx, "sales")
	if err != nil || sc.Scope != api.DataScopeDeptOnly {
		t.Fatalf("GetRoleScope: %+v err=%v", sc, err)
	}
	// tier 化登录经工厂可用（user 端点放行内核账号）。
	if _, err := svc.Register(ctx, &api.RegisterRequest{Identifier: "u", Password: "pass123"}); err != nil {
		t.Fatalf("register: %v", err)
	}
	if _, err := e.LoginInTier(ctx, &api.TieredLoginRequest{
		LoginRequest: api.LoginRequest{Identifier: "u", Password: "pass123"},
		Tier:         string(api.TierUser),
	}); err != nil {
		t.Fatalf("LoginInTier @ user: %v", err)
	}
	// 空分层账号 @ platform → 403（§4.6 强制项，工厂装配面同样生效）。
	if _, err := e.LoginInTier(ctx, &api.TieredLoginRequest{
		LoginRequest: api.LoginRequest{Identifier: "u", Password: "pass123"},
		Tier:         string(api.TierPlatform),
	}); api.StatusCode(err) != 403 {
		t.Fatalf("untiered @ platform = %v, want 403", err)
	}
}

func TestFactoryOrgAndScopeZeroDepsAre501(t *testing.T) {
	ctx := context.Background()
	svc, err := iam.New(iam.Config{}, iam.Deps{DB: newSQLite(t)})
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	o, ok := svc.(api.OrgService)
	if !ok {
		t.Fatalf("factory product %T does not expose api.OrgService", svc)
	}
	if _, err := o.CreateOrg(ctx, &api.OrgRequest{TenantCode: "acme", Name: "X"}); api.StatusCode(err) != 501 {
		t.Fatalf("unassembled CreateOrg = %v, want 501", err)
	}
	e := svc.(api.EIAMService)
	if err := e.SetRoleScope(ctx, "r", &api.RoleScope{Scope: api.DataScopeAll}); api.StatusCode(err) != 501 {
		t.Fatalf("unassembled SetRoleScope = %v, want 501", err)
	}
}
