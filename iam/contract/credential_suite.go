package contract

// RunCredentialSuite 锁凭证与会话面主链路：Login / Verify / Logout /
// ChangePassword / ResetPassword（5/17 方法）。共享不变量：登录失败不泄露
// 账号存在性（未命中与错密同 401）、会话可验签、登出幂等、改密须旧密、
// 重置是管理面。

import (
	"context"
	"testing"

	api "code.zhenbei.tech/unilibs/iam/api"
)

func RunCredentialSuite(t *testing.T, f *Fixture) {
	t.Helper()

	// 登录拒绝口径：未命中与密码错误同为 401（不泄露存在性——枚举面恒关）；
	// 空标识 400。
	t.Run("login_rejects_uniformly_without_existence_leak", func(t *testing.T) {
		svc := f.New(t).Service
		ctx := context.Background()
		id := mustRegister(t, svc, uid("login"))
		if _, err := svc.Login(ctx, &api.LoginRequest{Identifier: uid("login-miss"), Password: registerPassword}); api.StatusCode(err) != 401 {
			t.Fatalf("login unknown identifier = %v, want 401", err)
		}
		if _, err := svc.Login(ctx, &api.LoginRequest{Identifier: id.Identifier, Password: "tck-wrong-pass"}); api.StatusCode(err) != 401 {
			t.Fatalf("login wrong password = %v, want 401", err)
		}
		if _, err := svc.Login(ctx, &api.LoginRequest{Password: registerPassword}); api.StatusCode(err) != 400 {
			t.Fatalf("login empty identifier = %v, want 400", err)
		}
	})

	// 登录产物：token 非空、未过期、Principal 随行且归属建档身份。
	t.Run("login_issues_session_for_registered_identity", func(t *testing.T) {
		svc := f.New(t).Service
		id := mustRegister(t, svc, uid("login-ok"))
		sess := mustLogin(t, svc, id.Identifier, registerPassword)
		wantSessionShape(t, sess, id.ID, "login session")
	})

	// 验签：令牌还原主体（归属建档身份、权限码非 nil——空集是合法判定，
	// nil 是「未判定」）；垃圾/空令牌一律 401。
	t.Run("verify_resolves_principal_and_rejects_invalid_tokens", func(t *testing.T) {
		svc := f.New(t).Service
		ctx := context.Background()
		id := mustRegister(t, svc, uid("verify"))
		sess := mustLogin(t, svc, id.Identifier, registerPassword)

		p, err := svc.Verify(ctx, sess.Token)
		if err != nil {
			t.Fatalf("verify: %v", err)
		}
		if p.ID != id.ID {
			t.Fatalf("principal id = %q, want %q", p.ID, id.ID)
		}
		if p.PermissionCodes == nil {
			t.Fatalf("permission codes 为 nil（空集应为非 nil 切片——nil 是未判定）")
		}
		for _, tok := range []string{"tck-garbage-token", ""} {
			if _, err := svc.Verify(ctx, tok); api.StatusCode(err) != 401 {
				t.Fatalf("verify %q = %v, want 401", tok, err)
			}
		}
	})

	// 验签执法点：身份禁用 → 既有会话下次验签 403（local 直改存储 /
	// 远端改影子投影，两侧都以目录行状态为强制下线执法点）。
	t.Run("verify_enforces_disabled_identity", func(t *testing.T) {
		site := f.New(t)
		if site.SetStatus == nil {
			t.Skipf("%s: 执行位未提供 SetStatus 钩子——禁用执法子句跳过，非假绿", f.Name)
		}
		svc, ctx := site.Service, context.Background()
		id := mustRegister(t, svc, uid("disabled"))
		sess := mustLogin(t, svc, id.Identifier, registerPassword)

		site.SetStatus(t, id.ID, "disabled")
		if _, err := svc.Verify(ctx, sess.Token); api.StatusCode(err) != 403 {
			t.Fatalf("verify disabled identity = %v, want 403", err)
		}
	})

	// 登出幂等：未知令牌、重复登出都不得报错（吊销语义按 LogoutRevokes 声明
	// 分流，见下一用例）。
	t.Run("logout_is_idempotent", func(t *testing.T) {
		svc := f.New(t).Service
		ctx := context.Background()
		if err := svc.Logout(ctx, "tck-unknown-token"); err != nil {
			t.Fatalf("logout unknown token = %v, want nil（幂等）", err)
		}
		id := mustRegister(t, svc, uid("logout"))
		sess := mustLogin(t, svc, id.Identifier, registerPassword)
		if err := svc.Logout(ctx, sess.Token); err != nil {
			t.Fatalf("logout: %v", err)
		}
		if err := svc.Logout(ctx, sess.Token); err != nil {
			t.Fatalf("logout again = %v, want nil（幂等）", err)
		}
	})

	// 登出吊销子句：opaque 可吊销声明者锁死「登出后验签 401」；jwt / 远端
	// JWT 无本地吊销（文档化差异）——显式 skip，不假绿。
	t.Run("logout_revokes_session_when_declared", func(t *testing.T) {
		if !f.LogoutRevokes {
			t.Skipf("%s: Logout 不承诺本地吊销（无状态令牌/权威在服务端 jti 黑名单）——子句跳过，非假绿", f.Name)
		}
		svc := f.New(t).Service
		ctx := context.Background()
		id := mustRegister(t, svc, uid("revoke"))
		sess := mustLogin(t, svc, id.Identifier, registerPassword)
		if err := svc.Logout(ctx, sess.Token); err != nil {
			t.Fatalf("logout: %v", err)
		}
		if _, err := svc.Verify(ctx, sess.Token); api.StatusCode(err) != 401 {
			t.Fatalf("verify after logout = %v, want 401（已声明吊销）", err)
		}
	})

	// 改密：旧密错 401、空新密 400、成功后新密可登旧密作废、未知身份 404。
	t.Run("change_password_requires_old_secret", func(t *testing.T) {
		svc := f.New(t).Service
		ctx := context.Background()
		id, err := svc.Register(ctx, &api.RegisterRequest{Identifier: uid("chg"), Password: oldPassword})
		if err != nil {
			t.Fatalf("register: %v", err)
		}

		if err := svc.ChangePassword(ctx, id.ID, &api.ChangePasswordRequest{OldPassword: "tck-wrong-pass", NewPassword: newPassword}); api.StatusCode(err) != 401 {
			t.Fatalf("change with wrong old = %v, want 401", err)
		}
		if err := svc.ChangePassword(ctx, id.ID, &api.ChangePasswordRequest{OldPassword: oldPassword, NewPassword: ""}); api.StatusCode(err) != 400 {
			t.Fatalf("change to empty = %v, want 400", err)
		}
		if err := svc.ChangePassword(ctx, id.ID, &api.ChangePasswordRequest{OldPassword: oldPassword, NewPassword: newPassword}); err != nil {
			t.Fatalf("change: %v", err)
		}
		mustLogin(t, svc, id.Identifier, newPassword)
		if _, err := svc.Login(ctx, &api.LoginRequest{Identifier: id.Identifier, Password: oldPassword}); api.StatusCode(err) != 401 {
			t.Fatalf("login with old password = %v, want 401（旧密已作废）", err)
		}
		if err := svc.ChangePassword(ctx, api.NewUUID(), &api.ChangePasswordRequest{OldPassword: oldPassword, NewPassword: newPassword}); api.StatusCode(err) != 404 {
			t.Fatalf("change unknown identity = %v, want 404", err)
		}
	})

	// 管理面重置：不校验旧密；空新密 400；成功后新密可登旧密作废；未知身份 404。
	t.Run("reset_password_is_admin_surface", func(t *testing.T) {
		svc := f.New(t).Service
		ctx := context.Background()
		id, err := svc.Register(ctx, &api.RegisterRequest{Identifier: uid("rst"), Password: oldPassword})
		if err != nil {
			t.Fatalf("register: %v", err)
		}

		if err := svc.ResetPassword(ctx, id.ID, ""); api.StatusCode(err) != 400 {
			t.Fatalf("reset to empty = %v, want 400", err)
		}
		if err := svc.ResetPassword(ctx, id.ID, adminPassword); err != nil {
			t.Fatalf("reset: %v", err)
		}
		mustLogin(t, svc, id.Identifier, adminPassword)
		if _, err := svc.Login(ctx, &api.LoginRequest{Identifier: id.Identifier, Password: oldPassword}); api.StatusCode(err) != 401 {
			t.Fatalf("login with old password after reset = %v, want 401", err)
		}
		if err := svc.ResetPassword(ctx, api.NewUUID(), adminPassword); api.StatusCode(err) != 404 {
			t.Fatalf("reset unknown identity = %v, want 404", err)
		}
	})
}
