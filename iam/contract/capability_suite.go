package contract

// RunCapabilitySuite 锁五个能力面方法：AssignRoles / ListRoleNames / VerifyMFA /
// SelectTenant / ExchangeSession / EnsureIdentity（六个签名、五面：角色治理、
// MFA 门、租户选择门、两条外部身份信任缝）。
//
// 三态口径（对齐 Kotlin tck 的 supportsXxx() 缺席声明 + assumption 门控）：
//   - 结构性缺席（布尔 false / 场景 nil）：锁死「必须类型化 501 拒绝」——
//     「不支持」是显式契约行为，静默成功即假绿；
//   - 面在位但环境素材未配置（SkipReason 非空）：显式 skip，报告可见，非假绿；
//   - 面在位且素材齐：行为断言全量执行。

import (
	"context"
	"errors"
	"sort"
	"testing"

	api "code.zhenbei.tech/unilibs/iam/api"
)

// wrongCode 取一个与正确码不同的六位码（错码用例的操作数）。
func wrongCode(code string) string {
	if code != "000000" {
		return "000000"
	}
	return "111111"
}

func RunCapabilitySuite(t *testing.T, f *Fixture) {
	t.Helper()

	// 角色治理面：在位 → 整体替换语义（授权分配=整体替换，传空即清空）；
	// 缺席 → 类型化 501（远端行：角色治理权威在服务端）。
	t.Run("role_governance", func(t *testing.T) {
		svc, ctx := f.New(t).Service, context.Background()
		if !f.SupportsRoleGovernance {
			wantNotImplemented(t, svc.AssignRoles(ctx, api.NewUUID(), []string{"tck-teacher"}), "AssignRoles（缺席）")
			_, err := svc.ListRoleNames(ctx, api.NewUUID())
			wantNotImplemented(t, err, "ListRoleNames（缺席）")
			return
		}

		id := mustRegister(t, svc, uid("role"))
		if err := svc.AssignRoles(ctx, id.ID, []string{"tck-teacher"}); err != nil {
			t.Fatalf("assign roles: %v", err)
		}
		if names, err := svc.ListRoleNames(ctx, id.ID); err != nil || len(names) != 1 || names[0] != "tck-teacher" {
			t.Fatalf("roles = %v err=%v, want [tck-teacher]", names, err)
		}

		// 整体替换（非增量）：旧角色不残留。
		if err := svc.AssignRoles(ctx, id.ID, []string{"tck-finance", "tck-teacher"}); err != nil {
			t.Fatalf("reassign roles: %v", err)
		}
		names, err := svc.ListRoleNames(ctx, id.ID)
		if err != nil {
			t.Fatalf("list roles: %v", err)
		}
		sort.Strings(names)
		if len(names) != 2 || names[0] != "tck-finance" || names[1] != "tck-teacher" {
			t.Fatalf("roles after reassign = %v, want [tck-finance tck-teacher]", names)
		}

		// 传空即清空。
		if err := svc.AssignRoles(ctx, id.ID, nil); err != nil {
			t.Fatalf("clear roles: %v", err)
		}
		if names, err := svc.ListRoleNames(ctx, id.ID); err != nil || len(names) != 0 {
			t.Fatalf("roles after clear = %v err=%v, want empty", names, err)
		}
	})

	// MFA 门：Login 被拦 → 结构化 PendingError{mfa_required} 承载一次性
	// mfa_token（验证对错都消费，重放 401）；正码换真实会话。
	t.Run("mfa_gate", func(t *testing.T) {
		if f.MFA == nil {
			// 结构性缺席（local 内核：TOTP 进 roadmap）：锁死 501。
			svc := f.New(t).Service
			_, err := svc.VerifyMFA(context.Background(), "tck-mfa-token", "123456")
			wantNotImplemented(t, err, "VerifyMFA（缺席）")
			return
		}
		if f.MFA.SkipReason != "" {
			t.Skipf("%s: MFA 场景素材未配置（%s）——跳过，非假绿", f.Name, f.MFA.SkipReason)
		}
		svc, ctx, sc := f.New(t).Service, context.Background(), f.MFA

		pendingMFALogin := func() *api.PendingError {
			t.Helper()
			_, err := svc.Login(ctx, &api.LoginRequest{Identifier: sc.Identifier, Password: sc.Password})
			var pending *api.PendingError
			if !errors.As(err, &pending) || pending.Kind != api.PendingMFA || pending.MFAToken == "" {
				t.Fatalf("login = %v, want PendingError{%s} 携带 mfa_token", err, api.PendingMFA)
			}
			if api.StatusCode(err) != 401 {
				t.Fatalf("pending login code = %d, want 401", api.StatusCode(err))
			}
			return pending
		}

		first := pendingMFALogin()
		if _, err := svc.VerifyMFA(ctx, first.MFAToken, wrongCode(sc.Code)); api.StatusCode(err) != 401 {
			t.Fatalf("verify mfa wrong code = %v, want 401", err)
		}
		// mfa_token 一次性（验证对错都消费）：重放正码同样 401。
		if _, err := svc.VerifyMFA(ctx, first.MFAToken, sc.Code); api.StatusCode(err) != 401 {
			t.Fatalf("replay consumed mfa_token = %v, want 401（一次性）", err)
		}

		fresh := pendingMFALogin()
		sess, err := svc.VerifyMFA(ctx, fresh.MFAToken, sc.Code)
		if err != nil {
			t.Fatalf("verify mfa: %v", err)
		}
		if sess.Token == "" || sess.Principal == nil {
			t.Fatalf("mfa session = %+v, want token + principal", sess)
		}
		if p, err := svc.Verify(ctx, sess.Token); err != nil || p.ID == "" {
			t.Fatalf("verify mfa session = %+v err=%v", p, err)
		}
	})

	// 多租户选择门：Login 被拦 → PendingError{tenant_selection_required, 409}
	// 携带一次性 selection_token 与候选租户；免密路径必须携带 Identifier；
	// 免密选择换目标租户真实会话。
	t.Run("tenant_selection_gate", func(t *testing.T) {
		if f.TenantSelection == nil {
			// 结构性缺席（local 未装配租户扩展）：锁死 501。
			svc := f.New(t).Service
			_, err := svc.SelectTenant(context.Background(), &api.SelectTenantRequest{TenantCode: "tck-tenant"})
			wantNotImplemented(t, err, "SelectTenant（缺席）")
			return
		}
		if f.TenantSelection.SkipReason != "" {
			t.Skipf("%s: 租户选择场景素材未配置（%s）——跳过，非假绿", f.Name, f.TenantSelection.SkipReason)
		}
		svc, ctx, sc := f.New(t).Service, context.Background(), f.TenantSelection

		pendingSelectLogin := func() *api.PendingError {
			t.Helper()
			_, err := svc.Login(ctx, &api.LoginRequest{Identifier: sc.Identifier, Password: sc.Password})
			var pending *api.PendingError
			if !errors.As(err, &pending) || pending.Kind != api.PendingTenantSelection || pending.SelectionToken == "" {
				t.Fatalf("login = %v, want PendingError{%s} 携带 selection_token", err, api.PendingTenantSelection)
			}
			if api.StatusCode(err) != 409 {
				t.Fatalf("pending login code = %d, want 409", api.StatusCode(err))
			}
			if len(pending.AvailableTenants) < 1 {
				t.Fatalf("available tenants 为空，至少 1 个候选")
			}
			return pending
		}

		// 入参校验：缺目标租户 400；免密路径缺 Identifier 400（服务端强制，
		// local 装配租户扩展后同款）。
		if _, err := svc.SelectTenant(ctx, &api.SelectTenantRequest{Identifier: sc.Identifier, Password: sc.Password}); api.StatusCode(err) != 400 {
			t.Fatalf("select without tenant code = %v, want 400", err)
		}
		first := pendingSelectLogin()
		if _, err := svc.SelectTenant(ctx, &api.SelectTenantRequest{SelectionToken: first.SelectionToken, TenantCode: sc.TenantCode}); api.StatusCode(err) != 400 {
			t.Fatalf("passwordless without identifier = %v, want 400", err)
		}

		fresh := pendingSelectLogin()
		sess, err := svc.SelectTenant(ctx, &api.SelectTenantRequest{
			Identifier: sc.Identifier, TenantCode: sc.TenantCode, SelectionToken: fresh.SelectionToken,
		})
		if err != nil {
			t.Fatalf("select tenant: %v", err)
		}
		if sess.Token == "" || sess.Principal == nil {
			t.Fatalf("selected session = %+v, want token + principal", sess)
		}
		if p, err := svc.Verify(ctx, sess.Token); err != nil || p.ID == "" {
			t.Fatalf("verify selected session = %+v err=%v", p, err)
		}
	})

	// 外部身份兑换信任缝（ExchangeSession）：在位 → 凭 identifier 免密签发
	//（语义与 Login 一致，差异只在凭证来源；内部缝无枚举泄露面 → 未命中 404）；
	// 缺席 → 501（远端：凭证权威在外部身份服务）。
	t.Run("exchange_session_trust_seam", func(t *testing.T) {
		site := f.New(t)
		svc, ctx := site.Service, context.Background()
		if !f.SupportsExchangeSession {
			_, err := svc.ExchangeSession(ctx, "tck-openid")
			wantNotImplemented(t, err, "ExchangeSession（缺席）")
			return
		}

		id := mustRegister(t, svc, uid("exchange"))
		sess, err := svc.ExchangeSession(ctx, id.Identifier)
		if err != nil {
			t.Fatalf("exchange session: %v", err)
		}
		wantSessionShape(t, sess, id.ID, "exchange session")
		if p, err := svc.Verify(ctx, sess.Token); err != nil || p.ID != id.ID {
			t.Fatalf("verify exchange session = %+v err=%v", p, err)
		}
		if _, err := svc.ExchangeSession(ctx, uid("exchange-miss")); api.StatusCode(err) != 404 {
			t.Fatalf("exchange unknown identifier = %v, want 404（内部缝无枚举泄露面）", err)
		}
		if _, err := svc.ExchangeSession(ctx, ""); api.StatusCode(err) != 400 {
			t.Fatalf("exchange empty identifier = %v, want 400", err)
		}
		if site.SetStatus != nil {
			site.SetStatus(t, id.ID, "disabled")
			if _, err := svc.ExchangeSession(ctx, id.Identifier); api.StatusCode(err) != 403 {
				t.Fatalf("exchange disabled identity = %v, want 403", err)
			}
		}
	})

	// 外部身份静默建档信任缝（EnsureIdentity）：在位 → get-or-create 幂等，
	// 命中仅回填空缺（非空不覆盖、Attributes 键级只补缺失键），新建身份无
	// 口令（Login 恒 401）；缺席 → 501（远端：不代建外部身份）。
	t.Run("ensure_identity_trust_seam", func(t *testing.T) {
		svc, ctx := f.New(t).Service, context.Background()
		if !f.SupportsEnsureIdentity {
			_, err := svc.EnsureIdentity(ctx, &api.EnsureIdentityRequest{Identifier: "tck-openid"})
			wantNotImplemented(t, err, "EnsureIdentity（缺席）")
			return
		}

		ident := uid("ensure")
		first, err := svc.EnsureIdentity(ctx, &api.EnsureIdentityRequest{
			Identifier: ident, DisplayName: "TCK 外部用户", Avatar: "http://tck/1.png",
			Attributes: map[string]any{"union_id": "u-1"},
		})
		if err != nil {
			t.Fatalf("ensure create: %v", err)
		}
		if first.ID == "" || first.Status != api.StatusNormal {
			t.Fatalf("ensured identity = %+v", first)
		}

		// 幂等：同 identifier 收敛同一 ID；非空字段不覆盖、Attributes 键级只补缺失。
		second, err := svc.EnsureIdentity(ctx, &api.EnsureIdentityRequest{
			Identifier: ident, DisplayName: "改名尝试", Avatar: "http://tck/2.png",
			Attributes: map[string]any{"union_id": "u-other", "nickname": "昵称"},
		})
		if err != nil {
			t.Fatalf("ensure again: %v", err)
		}
		if second.ID != first.ID {
			t.Fatalf("second ensure id = %q, want %q（幂等收敛）", second.ID, first.ID)
		}
		if second.DisplayName != "TCK 外部用户" || second.Avatar != "http://tck/1.png" {
			t.Fatalf("既有非空字段被覆盖: %+v", second)
		}
		if second.Attributes["union_id"] != "u-1" || second.Attributes["nickname"] != "昵称" {
			t.Fatalf("attributes 回填口径不符（既有键不覆盖、缺失键补齐）: %v", second.Attributes)
		}

		// 空缺字段回填路径。
		blank, err := svc.EnsureIdentity(ctx, &api.EnsureIdentityRequest{Identifier: uid("ensure-blank")})
		if err != nil {
			t.Fatalf("ensure blank: %v", err)
		}
		filled, err := svc.EnsureIdentity(ctx, &api.EnsureIdentityRequest{
			Identifier: blank.Identifier, DisplayName: "TCK 回填名",
		})
		if err != nil {
			t.Fatalf("ensure backfill: %v", err)
		}
		if filled.ID != blank.ID || filled.DisplayName != "TCK 回填名" {
			t.Fatalf("backfilled = %+v, want same id %q with display name backfilled", filled, blank.ID)
		}

		// 静默建档身份无口令：Login 对任意密码恒 401。
		if _, err := svc.Login(ctx, &api.LoginRequest{Identifier: ident, Password: "tck-any-pass"}); api.StatusCode(err) != 401 {
			t.Fatalf("login on ensured identity = %v, want 401（无口令身份恒拒）", err)
		}
		if _, err := svc.EnsureIdentity(ctx, &api.EnsureIdentityRequest{}); api.StatusCode(err) != 400 {
			t.Fatalf("ensure empty identifier = %v, want 400", err)
		}
	})
}
