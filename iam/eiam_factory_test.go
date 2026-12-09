package iam_test

// EIAM 批次一工厂装配测试：Deps 零值 = 不装配（方法面 501）；租户三件套同给
// 才激活（DESIGN-EIAM §4.1）。svc.(api.EIAMService) 断言对工厂产物恒成功
// ——方法恒定义在 *localiam.Engine 上，装配与否由运行时行为表达。

import (
	"context"
	"testing"

	iam "code.zhenbei.tech/unilibs/iam"
	api "code.zhenbei.tech/unilibs/iam/api"
	localiam "code.zhenbei.tech/unilibs/iam/local"
)

func TestFactoryEIAMNotAssembledWithoutStores(t *testing.T) {
	ctx := context.Background()
	// 零值 Deps（只给 DB）：类型断言成功，但 EIAM 方法面未装配 → 501。
	svc, err := iam.New(iam.Config{}, iam.Deps{DB: newSQLite(t)})
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	e, ok := svc.(api.EIAMService)
	if !ok {
		t.Fatalf("factory product %T does not expose api.EIAMService", svc)
	}
	if _, err := e.CreateTenant(ctx, &api.TenantRequest{Code: "acme"}); api.StatusCode(err) != 501 {
		t.Fatalf("unassembled CreateTenant = %v, want 501", err)
	}
	if _, err := e.ListTenants(ctx); api.StatusCode(err) != 501 {
		t.Fatalf("unassembled ListTenants = %v, want 501", err)
	}
	if _, err := svc.SelectTenant(ctx, &api.SelectTenantRequest{Identifier: "x", Password: "y", TenantCode: "acme"}); api.StatusCode(err) != 501 {
		t.Fatalf("unassembled SelectTenant = %v, want 501", err)
	}
}

func TestFactoryEIAMAssembledWithTenantStores(t *testing.T) {
	ctx := context.Background()
	db := newSQLite(t)
	// AutoMigrate 需含 EIAM 新表（既有 newSQLite 只建三表，这里就地补）。
	if err := db.AutoMigrate(&localiam.TenantModel{}, &localiam.MemberModel{}, &localiam.PendingTokenModel{}); err != nil {
		t.Fatalf("migrate eiam tables: %v", err)
	}
	svc, err := iam.New(iam.Config{}, iam.Deps{
		DB:                db,
		TenantStore:       localiam.NewGormTenantStore(db),
		MemberStore:       localiam.NewGormMemberStore(db),
		PendingTokenStore: localiam.NewGormPendingTokenStore(db),
	})
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	e, ok := svc.(api.EIAMService)
	if !ok {
		t.Fatalf("factory product %T does not expose api.EIAMService", svc)
	}
	created, err := e.CreateTenant(ctx, &api.TenantRequest{Code: "acme", Name: "Acme"})
	if err != nil || created.Code != "acme" {
		t.Fatalf("CreateTenant: %+v err=%v", created, err)
	}
	// 成员建档 + 单成员登录静默进入租户（EIAM 门经工厂装配激活）。
	if _, err := svc.Register(ctx, &api.RegisterRequest{Identifier: "emp", Password: "pass123"}); err != nil {
		t.Fatalf("register: %v", err)
	}
	m, err := e.EnsureMember(ctx, &api.EnsureMemberRequest{Identifier: "emp", TenantCode: "acme"})
	if err != nil {
		t.Fatalf("EnsureMember: %v", err)
	}
	sess, err := svc.Login(ctx, &api.LoginRequest{Identifier: "emp", Password: "pass123"})
	if err != nil || sess.Principal.TenantCode != "acme" {
		t.Fatalf("login: sess=%+v err=%v", sess, err)
	}
	if err := e.SetMemberStatus(ctx, m.IdentityID, "acme", api.MemberStatusDisabled); err != nil {
		t.Fatalf("SetMemberStatus: %v", err)
	}
	if _, err := svc.Login(ctx, &api.LoginRequest{Identifier: "emp", Password: "pass123"}); api.StatusCode(err) != 403 {
		t.Fatalf("login after member disabled = %v, want 403", err)
	}
}
