package iam_test

// MFA 与会话管理批次的工厂装配测试：Deps.TotpStore + PendingTokenStore 成对
// 非 nil → 激活 localiam.WithMFA（MFA 面在位、登录过门）；零值/半装配 = 不装配
//（MFA 面 501，登录路径零改动）。会话管理面随 opaque 默认装配（issuer 断言）。

import (
	"context"
	"testing"

	iam "code.zhenbei.tech/unilibs/iam"
	api "code.zhenbei.tech/unilibs/iam/api"
	localiam "code.zhenbei.tech/unilibs/iam/local"
)

func TestFactoryMFAAssembled(t *testing.T) {
	ctx := context.Background()
	db := newSQLite(t)
	if err := db.AutoMigrate(&localiam.PendingTokenModel{}); err != nil {
		t.Fatalf("migrate pending tokens: %v", err)
	}
	svc, err := iam.New(iam.Config{}, iam.Deps{
		DB:                db,
		TotpStore:         localiam.NewGormIdentityStore(db),
		PendingTokenStore: localiam.NewGormPendingTokenStore(db),
	})
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	m, ok := svc.(api.MFAService)
	if !ok {
		t.Fatalf("factory product %T does not expose api.MFAService", svc)
	}
	id, err := svc.Register(ctx, &api.RegisterRequest{Identifier: "alice", Password: "pass123"})
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	if _, err := m.SetupMFA(ctx, id.ID); err != nil {
		t.Fatalf("setup mfa via factory: %v", err)
	}
	if st, err := m.MFAStatus(ctx, id.ID); err != nil || st.Enabled {
		t.Fatalf("status after setup = %+v err=%v, want disabled", st, err)
	}
}

// TestFactoryMFAHalfWiredStaysOff：只给 TotpStore（缺 PendingTokenStore）=
// 成对装配纪律，MFA 面仍 501、登录无门。
func TestFactoryMFAHalfWiredStaysOff(t *testing.T) {
	ctx := context.Background()
	db := newSQLite(t)
	if err := db.AutoMigrate(&localiam.PendingTokenModel{}); err != nil {
		t.Fatalf("migrate pending tokens: %v", err)
	}
	svc, err := iam.New(iam.Config{}, iam.Deps{
		DB:        db,
		TotpStore: localiam.NewGormIdentityStore(db),
	})
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	if _, err := svc.VerifyMFA(ctx, "tok", "123456"); api.StatusCode(err) != 501 {
		t.Fatalf("half-wired VerifyMFA = %v, want 501", err)
	}
	m, ok := svc.(api.MFAService)
	if !ok {
		t.Fatalf("factory product %T does not expose api.MFAService", svc)
	}
	if _, err := m.SetupMFA(ctx, "any"); api.StatusCode(err) != 501 {
		t.Fatalf("half-wired SetupMFA = %v, want 501", err)
	}
	// 登录路径零改动。
	if _, err := svc.Register(ctx, &api.RegisterRequest{Identifier: "alice", Password: "pass123"}); err != nil {
		t.Fatalf("register: %v", err)
	}
	if _, err := svc.Login(ctx, &api.LoginRequest{Identifier: "alice", Password: "pass123"}); err != nil {
		t.Fatalf("login on half-wired mfa: %v", err)
	}
}

// TestFactorySessionAdminOnOpaque：opaque 默认装配下工厂产物暴露会话管理面。
func TestFactorySessionAdminOnOpaque(t *testing.T) {
	ctx := context.Background()
	db := newSQLite(t)
	svc, err := iam.New(iam.Config{}, iam.Deps{DB: db})
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	admin, ok := svc.(api.SessionAdminService)
	if !ok {
		t.Fatalf("factory product %T does not expose api.SessionAdminService", svc)
	}
	id, err := svc.Register(ctx, &api.RegisterRequest{Identifier: "alice", Password: "pass123"})
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	sess, err := svc.Login(ctx, &api.LoginRequest{Identifier: "alice", Password: "pass123"})
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	rows, err := admin.ListSessionsByIdentity(ctx, id.ID, sess.Token)
	if err != nil || len(rows) != 1 || !rows[0].Current {
		t.Fatalf("list = %+v err=%v, want 1 current row", rows, err)
	}
	if revoked, err := admin.RevokeOtherSessions(ctx, id.ID, sess.Token); err != nil || revoked != 0 {
		t.Fatalf("revoke others = %d err=%v, want 0", revoked, err)
	}
}
