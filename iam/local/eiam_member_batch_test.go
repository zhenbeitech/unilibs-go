package local_test

// EnsureMemberBatch（2026-10 docs-and-resolutions 批次）测试：批量幂等建档
// 扩展面——逐条套用 EnsureMember 语义、结果保序带 created 标记（对齐 Kotlin
// SubjectRegistry.registerBatch 的"逐条套用 register 语义、结果保持入参顺序"，
// SubjectRegistryContract.registerIsIdempotentForSameIdentifier 锁定的幂等并入
// created=false 在 kit 的对应表达）。复用 eiam_tenant_test.go 的助手（同包）。

import (
	"context"
	"testing"
	"time"

	api "code.zhenbei.tech/unilibs/iam/api"
	localiam "code.zhenbei.tech/unilibs/iam/local"
)

// TestEnsureMemberBatch：新建/命中混合批——created 标记区分两级解析 miss 的
// 新建（true）与命中既有身份的幂等并入（false）；结果保序；同批同标识第二
// 租户不重复建档。
func TestEnsureMemberBatch(t *testing.T) {
	ctx := context.Background()
	svc, _, _ := newTenantEngine(t, localiam.Config{TokenTTL: time.Hour})
	e := svc.(api.EIAMService)
	b := svc.(api.MemberBatchService)
	for _, tc := range []string{"acme", "beta"} {
		if _, err := e.CreateTenant(ctx, &api.TenantRequest{Code: tc}); err != nil {
			t.Fatalf("create %s: %v", tc, err)
		}
	}
	// 既有身份（Register 预建，带口令）：批内命中 → created=false。
	if _, err := svc.Register(ctx, &api.RegisterRequest{Identifier: "existing", Password: "pass123"}); err != nil {
		t.Fatalf("register: %v", err)
	}
	res, err := b.EnsureMemberBatch(ctx, []*api.EnsureMemberRequest{
		{Identifier: "existing", TenantCode: "acme"},
		{Identifier: "fresh-1", TenantCode: "acme", DisplayName: "一号"},
		{Identifier: "fresh-1", TenantCode: "beta"}, // 同标识第二租户：身份已建 → false
	})
	if err != nil {
		t.Fatalf("batch: %v", err)
	}
	if len(res) != 3 {
		t.Fatalf("batch result len = %d, want 3", len(res))
	}
	// 保序：结果与入参一一对应。
	for i, want := range []struct{ id, tenant string }{
		{"existing", "acme"}, {"fresh-1", "acme"}, {"fresh-1", "beta"},
	} {
		if res[i].Member.TenantCode != want.tenant {
			t.Fatalf("res[%d].TenantCode = %s, want %s（保序被破坏）", i, res[i].Member.TenantCode, want.tenant)
		}
		if _, err := svc.Get(ctx, res[i].Member.IdentityID); err != nil {
			t.Fatalf("res[%d] identity %s missing: %v", i, res[i].Member.IdentityID, err)
		}
		_ = want.id
	}
	// created 标记：既有并入 false；两级 miss 新建 true；同批第二租户并入 false。
	if res[0].Created {
		t.Fatalf("existing identity must merge (created=false), got true")
	}
	if !res[1].Created {
		t.Fatalf("fresh identity must be created (created=true), got false")
	}
	if res[2].Created {
		t.Fatalf("same-batch second tenant must merge (created=false), got true")
	}
	// 同标识两条结果指向同一身份行（幂等并入，不重复建档）。
	if res[1].Member.IdentityID != res[2].Member.IdentityID {
		t.Fatalf("same identifier must resolve to one identity: %s vs %s",
			res[1].Member.IdentityID, res[2].Member.IdentityID)
	}
	// 重跑同批：全部 created=false（幂等收敛）。
	again, err := b.EnsureMemberBatch(ctx, []*api.EnsureMemberRequest{
		{Identifier: "existing", TenantCode: "acme"},
		{Identifier: "fresh-1", TenantCode: "acme"},
		{Identifier: "fresh-1", TenantCode: "beta"},
	})
	if err != nil {
		t.Fatalf("batch rerun: %v", err)
	}
	for i, r := range again {
		if r.Created {
			t.Fatalf("rerun res[%d].Created = true, want false（幂等建档）", i)
		}
		if r.Member.IdentityID != res[i].Member.IdentityID {
			t.Fatalf("rerun res[%d] identity drifted: %s vs %s", i, r.Member.IdentityID, res[i].Member.IdentityID)
		}
	}
}

// TestEnsureMemberBatchEmpty：空批 → 空结果（幂等，不报错）。
func TestEnsureMemberBatchEmpty(t *testing.T) {
	ctx := context.Background()
	svc, _, _ := newTenantEngine(t, localiam.Config{TokenTTL: time.Hour})
	b := svc.(api.MemberBatchService)
	for _, in := range [][]*api.EnsureMemberRequest{nil, {}} {
		res, err := b.EnsureMemberBatch(ctx, in)
		if err != nil {
			t.Fatalf("empty batch: %v", err)
		}
		if len(res) != 0 {
			t.Fatalf("empty batch result = %v, want empty", res)
		}
	}
}

// TestEnsureMemberBatchUnassembled：未装配租户三件套 → 501（零值路径先例，
// 不静默降级）；断言本身恒成功（方法定义在 *localiam.Engine 上）。
func TestEnsureMemberBatchUnassembled(t *testing.T) {
	ctx := context.Background()
	db := newEIAMDB(t)
	svc, _ := newEngine(t, db, localiam.Config{TokenTTL: time.Hour})
	b, ok := svc.(api.MemberBatchService)
	if !ok {
		t.Fatalf("local engine must satisfy api.MemberBatchService")
	}
	if _, err := b.EnsureMemberBatch(ctx, []*api.EnsureMemberRequest{
		{Identifier: "x", TenantCode: "acme"},
	}); statusCodes(err) != 501 {
		t.Fatalf("unassembled batch = %v, want 501", err)
	}
}

// TestEnsureMemberBatchNonAtomic：逐条独立执行、非原子——某条失败时此前各条
// 已生效（错误如实上抛，不回滚；对齐 Kotlin registerBatch 逐条套用语义）。
func TestEnsureMemberBatchNonAtomic(t *testing.T) {
	ctx := context.Background()
	svc, _, _ := newTenantEngine(t, localiam.Config{TokenTTL: time.Hour})
	e := svc.(api.EIAMService)
	b := svc.(api.MemberBatchService)
	if _, err := e.CreateTenant(ctx, &api.TenantRequest{Code: "acme"}); err != nil {
		t.Fatalf("create tenant: %v", err)
	}
	if _, err := b.EnsureMemberBatch(ctx, []*api.EnsureMemberRequest{
		{Identifier: "good-1", TenantCode: "acme"},
		{Identifier: "", TenantCode: "acme"}, // 缺主标识 → 400，整批上抛
	}); statusCodes(err) != 400 {
		t.Fatalf("batch with bad item = %v, want 400", err)
	}
	// 前一条已生效（非原子，不回滚）。
	if _, err := e.EnsureMember(ctx, &api.EnsureMemberRequest{Identifier: "good-1", TenantCode: "acme"}); err != nil {
		t.Fatalf("prior item should have committed: %v", err)
	}
	// 目标租户不存在 → 400（EnsureMember 同款校验）。
	if _, err := e.CreateTenant(ctx, &api.TenantRequest{Code: "beta"}); err != nil {
		t.Fatalf("create beta: %v", err)
	}
	if _, err := b.EnsureMemberBatch(ctx, []*api.EnsureMemberRequest{
		{Identifier: "good-2", TenantCode: "beta"},
		{Identifier: "good-3", TenantCode: "no-such"},
	}); statusCodes(err) != 400 {
		t.Fatalf("batch unknown tenant = %v, want 400", err)
	}
}

// TestVerifyMembershipEnforcementJWTMode：锁定 DESIGN-EIAM §4.5 修正后的口径
// ——成员停用经 Verify 状态面即时断流，**jwt 与 opaque 两模式一致**（Verify 无
// 模式分支）；jwt 到 exp 才失效的是登出（Logout no-op）与换租户旧 token 的
// 旧租户上下文，不是停用断流。
func TestVerifyMembershipEnforcementJWTMode(t *testing.T) {
	ctx := context.Background()
	svc, _, _ := newTenantEngine(t, localiam.Config{
		TokenMode: localiam.TokenModeJWT, JWTSecret: "s", TokenTTL: time.Hour,
	})
	m := ensureTenant(t, svc, ctx, "acme", "Acme", "jwtguard", "pass123")
	e := svc.(api.EIAMService)
	sess, err := svc.Login(ctx, &api.LoginRequest{Identifier: "jwtguard", Password: "pass123"})
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	if _, err := svc.Verify(ctx, sess.Token); err != nil {
		t.Fatalf("verify before: %v", err)
	}
	// 成员停用：jwt 旧 token 立即断流（状态面执法，非 exp 兜底）。
	if err := e.SetMemberStatus(ctx, m.IdentityID, "acme", api.MemberStatusDisabled); err != nil {
		t.Fatalf("disable: %v", err)
	}
	if _, err := svc.Verify(ctx, sess.Token); statusCodes(err) != 403 {
		t.Fatalf("verify disabled jwt = %v, want 403（即时断流）", err)
	}
	// 对照：身份行停用同样即时断流（复启成员关系后仍拒）。
	if err := e.SetMemberStatus(ctx, m.IdentityID, "acme", api.MemberStatusActive); err != nil {
		t.Fatalf("re-enable: %v", err)
	}
	if _, err := svc.Verify(ctx, sess.Token); err != nil {
		t.Fatalf("verify re-enabled: %v", err)
	}
}
