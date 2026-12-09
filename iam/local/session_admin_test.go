package local_test

// 账号级会话管理面（2026-10 MFA/会话批次）测试：ListSessionsByIdentity（脱敏 +
// 当前标记 + 过期惰性清理）与 RevokeOtherSessions（排除当前会话、返回实际
// 吊销数）。行为对齐 Kotlin IamSessionStore.listByAccount/revokeOthers
//（token 脱敏只作标识不回传完整凭据；吊销保留 current）。

import (
	"context"
	"testing"
	"time"

	api "code.zhenbei.tech/unilibs/iam/api"
	localiam "code.zhenbei.tech/unilibs/iam/local"
)

func loginSession(t *testing.T, svc api.Service, ctx context.Context, identifier string) *api.Session {
	t.Helper()
	sess, err := svc.Login(ctx, &api.LoginRequest{Identifier: identifier, Password: "pass123"})
	if err != nil {
		t.Fatalf("login %s: %v", identifier, err)
	}
	return sess
}

// TestSessionAdminListAndRevokeOthers：三端登录 → 列表脱敏 + current 标记 →
// 踢出其他设备（current 存活、其余 Verify 401）。
func TestSessionAdminListAndRevokeOthers(t *testing.T) {
	ctx := context.Background()
	svc, _ := newEngine(t, newDB(t), localiam.Config{TokenTTL: time.Hour})
	if _, err := svc.Register(ctx, &api.RegisterRequest{Identifier: "alice", Password: "pass123"}); err != nil {
		t.Fatalf("register: %v", err)
	}
	admin := svc.(api.SessionAdminService)
	s1 := loginSession(t, svc, ctx, "alice")
	s2 := loginSession(t, svc, ctx, "alice")
	s3 := loginSession(t, svc, ctx, "alice")

	id, err := svc.GetByIdentifier(ctx, "alice")
	if err != nil {
		t.Fatalf("get identity: %v", err)
	}
	rows, err := admin.ListSessionsByIdentity(ctx, id.ID, s2.Token)
	if err != nil {
		t.Fatalf("list sessions: %v", err)
	}
	if len(rows) != 3 {
		t.Fatalf("sessions = %d rows, want 3", len(rows))
	}
	currents := 0
	for _, r := range rows {
		// 脱敏：只回传前 8 字符 + …（UUID 36 字符），完整凭据不落列表。
		if r.SessionID == s1.Token || r.SessionID == s2.Token || r.SessionID == s3.Token {
			t.Fatalf("session id %q 未脱敏（完整 token 不得回传）", r.SessionID)
		}
		if want := s2.Token[:8] + "…"; r.Current && r.SessionID != want {
			t.Fatalf("current row = %q, want masked %q", r.SessionID, want)
		}
		if r.Current {
			currents++
		}
		if r.CreatedAt.IsZero() || r.ExpiresAt.IsZero() {
			t.Fatalf("row %+v 缺时间字段", r)
		}
	}
	if currents != 1 {
		t.Fatalf("current marks = %d, want 1", currents)
	}

	// 踢出其他设备：返回实际吊销数 2；current 存活、其余 401。
	revoked, err := admin.RevokeOtherSessions(ctx, id.ID, s2.Token)
	if err != nil {
		t.Fatalf("revoke others: %v", err)
	}
	if revoked != 2 {
		t.Fatalf("revoked = %d, want 2", revoked)
	}
	if _, err := svc.Verify(ctx, s1.Token); api.StatusCode(err) != 401 {
		t.Fatalf("verify s1 after revoke = %v, want 401", err)
	}
	if _, err := svc.Verify(ctx, s3.Token); api.StatusCode(err) != 401 {
		t.Fatalf("verify s3 after revoke = %v, want 401", err)
	}
	if _, err := svc.Verify(ctx, s2.Token); err != nil {
		t.Fatalf("verify current after revoke: %v", err)
	}
	// 列表只剩当前会话。
	rows, err = admin.ListSessionsByIdentity(ctx, id.ID, s2.Token)
	if err != nil || len(rows) != 1 || !rows[0].Current {
		t.Fatalf("after revoke rows = %+v err=%v, want 1 current row", rows, err)
	}
}

// TestSessionAdminListCleansExpired：过期会话不进列表且被惰性清理（对齐
// Kotlin listByAccount 的僵尸 token drop）。
func TestSessionAdminListCleansExpired(t *testing.T) {
	ctx := context.Background()
	db := newDB(t)
	svc, _ := newEngine(t, db, localiam.Config{TokenTTL: time.Hour})
	if _, err := svc.Register(ctx, &api.RegisterRequest{Identifier: "alice", Password: "pass123"}); err != nil {
		t.Fatalf("register: %v", err)
	}
	s1 := loginSession(t, svc, ctx, "alice")
	s2 := loginSession(t, svc, ctx, "alice")
	// 直改过期时刻模拟 s1 已死。
	if err := db.Model(&localiam.SessionModel{}).Where("id = ?", s1.Token).
		Update("expires_at", time.Now().Add(-time.Hour)).Error; err != nil {
		t.Fatalf("expire s1: %v", err)
	}
	id, _ := svc.GetByIdentifier(ctx, "alice")
	admin := svc.(api.SessionAdminService)
	rows, err := admin.ListSessionsByIdentity(ctx, id.ID, "")
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(rows) != 1 || rows[0].SessionID != s2.Token[:8]+"…" {
		t.Fatalf("rows = %+v, want only alive s2", rows)
	}
	var n int64
	db.Model(&localiam.SessionModel{}).Where("id = ?", s1.Token).Count(&n)
	if n != 0 {
		t.Fatalf("expired row not cleaned: %d", n)
	}
	// RevokeOthers 只数活的：s1 已死不计入。
	revoked, err := admin.RevokeOtherSessions(ctx, id.ID, s2.Token)
	if err != nil || revoked != 0 {
		t.Fatalf("revoke with only current alive = %d err=%v, want 0", revoked, err)
	}
}

// TestSessionAdminOtherIdentityIsolated：列表/踢出按身份隔离，不误伤他人。
func TestSessionAdminOtherIdentityIsolated(t *testing.T) {
	ctx := context.Background()
	svc, _ := newEngine(t, newDB(t), localiam.Config{TokenTTL: time.Hour})
	for _, name := range []string{"alice", "bob"} {
		if _, err := svc.Register(ctx, &api.RegisterRequest{Identifier: name, Password: "pass123"}); err != nil {
			t.Fatalf("register %s: %v", name, err)
		}
	}
	aliceSess := loginSession(t, svc, ctx, "alice")
	bobSess := loginSession(t, svc, ctx, "bob")
	aliceID, _ := svc.GetByIdentifier(ctx, "alice")
	bobID, _ := svc.GetByIdentifier(ctx, "bob")
	admin := svc.(api.SessionAdminService)
	if rows, err := admin.ListSessionsByIdentity(ctx, aliceID.ID, aliceSess.Token); err != nil || len(rows) != 1 {
		t.Fatalf("alice rows = %+v err=%v, want 1", rows, err)
	}
	if revoked, err := admin.RevokeOtherSessions(ctx, aliceID.ID, aliceSess.Token); err != nil || revoked != 0 {
		t.Fatalf("alice revoke others = %d err=%v, want 0", revoked, err)
	}
	if _, err := svc.Verify(ctx, bobSess.Token); err != nil {
		t.Fatalf("bob session affected by alice revoke: %v", err)
	}
	_ = bobID
}

// TestSessionAdminJWTMode501：jwt 模式无会话真源（无吊销），两方法恒 501。
func TestSessionAdminJWTMode501(t *testing.T) {
	ctx := context.Background()
	svc, _ := newEngine(t, newDB(t), localiam.Config{
		TokenMode: localiam.TokenModeJWT, JWTSecret: "test-secret", TokenTTL: time.Hour})
	if _, err := svc.Register(ctx, &api.RegisterRequest{Identifier: "alice", Password: "pass123"}); err != nil {
		t.Fatalf("register: %v", err)
	}
	id, _ := svc.GetByIdentifier(ctx, "alice")
	admin := svc.(api.SessionAdminService)
	if _, err := admin.ListSessionsByIdentity(ctx, id.ID, ""); api.StatusCode(err) != 501 {
		t.Fatalf("jwt list = %v, want 501", err)
	}
	if _, err := admin.RevokeOtherSessions(ctx, id.ID, ""); api.StatusCode(err) != 501 {
		t.Fatalf("jwt revoke = %v, want 501", err)
	}
}
