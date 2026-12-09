package local_test

// 跨引擎契约套件（TCK）的 local 执行位（对齐 Kotlin unilibs-iam 的
// LocalSubjectRegistryContractTest 系：testFixtures 契约基类的进程内实例化行）。
// 套件本体在 iam/contract 包（双执行位共享的同一批断言），本文件只负责构造
// fixture：sqlite 内存库 + 模块默认 GORM store + opaque 令牌，内核装配
//（租户/机器/标识扩展不装——对应能力面按「结构性缺席」锁死 501，与
// DESIGN-EIAM 的内核语义一致）；角色面装配角色存储，行为断言全量执行。

import (
	"context"
	"testing"
	"time"

	api "code.zhenbei.tech/unilibs/iam/api"
	"code.zhenbei.tech/unilibs/iam/contract"
	localiam "code.zhenbei.tech/unilibs/iam/local"
)

// TestContractLocalExecutionSite：同一契约断言由 local 引擎执行（第一执行位）。
func TestContractLocalExecutionSite(t *testing.T) {
	contract.RunServiceSuite(t, &contract.Fixture{
		Name: "local",
		// 每个用例独立构造（套件约定）：目录计数等断言依赖全新执行位，
		// 用例间状态不串扰。
		New: func(t *testing.T) *contract.Site {
			t.Helper()
			db := newDB(t)
			svc, store := newEngine(t, db, localiam.Config{},
				localiam.WithRoles(localiam.NewGormRoleStore(db)))
			return &contract.Site{
				Service: svc,
				// 执法类断言（禁用 → 403）经存储直改状态：api.Service 面不
				// 暴露状态写（管理面语义），执行位以自家通道提供。
				SetStatus: func(t *testing.T, identityID, status string) {
					t.Helper()
					if err := store.Update(context.Background(), identityID, map[string]any{"status": status}); err != nil {
						t.Fatalf("set status %q: %v", status, err)
					}
				},
			}
		},
		// 内核装配的能力面声明（spec §7.1 缺席声明模式）：
		SupportsRoleGovernance:  true, // WithRoles 已装配
		SupportsExchangeSession: true, // 信任缝为 local 内建能力
		SupportsEnsureIdentity:  true,
		LogoutRevokes:           true, // opaque 令牌可吊销
		// MFA/租户选择在 local 内核为结构性缺席（TOTP 进 roadmap；租户扩展
		// 未装配）：套件锁死 VerifyMFA/SelectTenant 必须类型化 501，不静默。
		MFA:             nil,
		TenantSelection: nil,
	})
}

// TestContractLocalMFAExecutionSite：local TOTP MFA（2026-10 MFA 批次）在位后
// 的第二 local 执行位——MFA 门从「结构性缺席」转为「行为断言全量执行」。
// 只跑能力面套件（RunCapabilitySuite）：场景账号随 fixture.New 预建，会破坏
// 身份套件的 fresh count=0 断言（套件约定每个 New 是零目录执行位）；身份/
// 凭证主链路已由内核执行位覆盖，本位聚焦 MFA 门在位后的能力面行为。时钟
// 钉死在 RFC 6238 向量时刻（T=59）+ 固定密钥：场景动态码恒定，确定性执行
// （TokenTTL 取百年——会话过期相对钉死时钟计算）。
func TestContractLocalMFAExecutionSite(t *testing.T) {
	const (
		scenarioIdentifier = "tck-mfa-alice"
		scenarioSecret     = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	)
	frozen := time.Unix(59, 0).UTC()
	var totp localiam.TotpService
	contract.RunCapabilitySuite(t, &contract.Fixture{
		Name: "local+mfa",
		New: func(t *testing.T) *contract.Site {
			t.Helper()
			db := newDB(t)
			if err := db.AutoMigrate(&localiam.PendingTokenModel{}); err != nil {
				t.Fatalf("migrate pending tokens: %v", err)
			}
			ids := localiam.NewGormIdentityStore(db)
			svc, store := newEngine(t, db, localiam.Config{TokenTTL: 100 * 365 * 24 * time.Hour},
				localiam.WithRoles(localiam.NewGormRoleStore(db)),
				localiam.WithMFA(ids, localiam.NewGormPendingTokenStore(db)),
				localiam.WithClock(func() time.Time { return frozen }))
			// 场景账号：注册 + 直写固定密钥启用（MFA 已 enroll 的前置状态）。
			id, err := svc.Register(context.Background(), &api.RegisterRequest{
				Identifier: scenarioIdentifier, Password: registerPasswordOf(t)})
			if err != nil {
				t.Fatalf("register scenario account: %v", err)
			}
			secret, enabled := scenarioSecret, true
			if err := store.UpdateTotp(context.Background(), id.ID, &secret, &enabled); err != nil {
				t.Fatalf("enroll totp: %v", err)
			}
			return &contract.Site{Service: svc}
		},
		SupportsRoleGovernance:  true,
		SupportsExchangeSession: true,
		SupportsEnsureIdentity:  true,
		LogoutRevokes:           true,
		MFA: &contract.MFAScenario{
			Identifier: scenarioIdentifier,
			Password:   registerPasswordOf(t),
			Code:       totp.CurrentCode(scenarioSecret, frozen),
		},
		TenantSelection: nil, // 租户扩展未装配：结构性缺席
	})
}

// registerPasswordOf 是套件用例的建档口令（contract 包私有常量的执行位复读）。
func registerPasswordOf(t *testing.T) string {
	t.Helper()
	return "tck-register-pass"
}
