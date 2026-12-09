package iam_test

// EIAM 批次三（多标识）工厂装配测试：Deps.IdentifierStore 非_nil → 激活
// localiam.WithIdentifiers；零值 = 不装配（Register 携带标识 501、LinkIdentifier
// 501），内核语义不受影响（DESIGN-EIAM §2.5/§4.1）。

import (
	"context"
	"testing"

	iam "code.zhenbei.tech/unilibs/iam"
	api "code.zhenbei.tech/unilibs/iam/api"
	localiam "code.zhenbei.tech/unilibs/iam/local"
)

func TestFactoryIdentifierStoreAssembled(t *testing.T) {
	ctx := context.Background()
	db := newSQLite(t)
	if err := db.AutoMigrate(&localiam.IdentifierModel{}); err != nil {
		t.Fatalf("migrate identifiers: %v", err)
	}
	svc, err := iam.New(iam.Config{}, iam.Deps{
		DB:              db,
		IdentifierStore: localiam.NewGormIdentifierStore(db),
	})
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	e, ok := svc.(api.EIAMService)
	if !ok {
		t.Fatalf("factory product %T does not expose api.EIAMService", svc)
	}

	// Register 同批挂标识 → 全部成为登录键。
	if _, err := svc.Register(ctx, &api.RegisterRequest{Identifier: "nina", Password: "pass123",
		Identifiers: []api.Identifier{{Type: api.IdentifierTypeEmail, Value: "nina@corp.example"}}}); err != nil {
		t.Fatalf("register with identifiers: %v", err)
	}
	sess, err := svc.Login(ctx, &api.LoginRequest{Identifier: "nina@corp.example", Password: "pass123"})
	if err != nil || sess.Principal.Identifier != "nina" {
		t.Fatalf("login by email: %+v, %v", sess, err)
	}
	// LinkIdentifier 方法面激活。
	list, err := e.ListIdentifiers(ctx, sess.Principal.ID)
	if err != nil || len(list) != 1 || list[0].Type != api.IdentifierTypeEmail {
		t.Fatalf("list identifiers = %+v, %v", list, err)
	}
}

func TestFactoryIdentifierStoreZeroValue(t *testing.T) {
	ctx := context.Background()
	svc, err := iam.New(iam.Config{}, iam.Deps{DB: newSQLite(t)})
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	e, ok := svc.(api.EIAMService)
	if !ok {
		t.Fatalf("factory product %T does not expose api.EIAMService", svc)
	}
	// 不装配：携带标识 Register → 501；管理方法面 501；普通注册登录零改动。
	if _, err := svc.Register(ctx, &api.RegisterRequest{Identifier: "oscar", Password: "pass123",
		Identifiers: []api.Identifier{{Type: api.IdentifierTypeEmail, Value: "oscar@corp.example"}}}); api.StatusCode(err) != 501 {
		t.Fatalf("register with identifiers, unassembled = %v, want 501", err)
	}
	if err := e.LinkIdentifier(ctx, "any", api.Identifier{Type: "email", Value: "x"}); api.StatusCode(err) != 501 {
		t.Fatalf("link, unassembled = %v, want 501", err)
	}
	if _, err := svc.Register(ctx, &api.RegisterRequest{Identifier: "oscar", Password: "pass123"}); err != nil {
		t.Fatalf("plain register: %v", err)
	}
	sess, err := svc.Login(ctx, &api.LoginRequest{Identifier: "oscar", Password: "pass123"})
	if err != nil {
		t.Fatalf("plain login: %v", err)
	}
	if sess.Principal.TenantCode != "" || sess.Principal.Tier != "" {
		t.Fatalf("kernel principal polluted: %+v", sess.Principal)
	}
}
