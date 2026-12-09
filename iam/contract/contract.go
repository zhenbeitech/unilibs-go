// Package contract 是 IAM kit 的跨引擎可执行契约套件（TCK，治理面）。
//
// 形态对齐 Kotlin unilibs-iam 的 testFixtures 契约基类（tck/ 目录八个
// Contract 基类）：同一批断言写一次，由 local 引擎与远端适配两个执行位各自
// 构造 fixture 执行——「同一断言跑 local Engine 与远端（服务端）适配」，两实现的语义
// 漂移由套件红一端暴露，不再依赖人工比对。Go 无继承，套件以
// RunXxxSuite(t, fixture) 函数暴露；执行位：
//
//   - local 行（local/contract_test.go）：sqlite 内存库 + 默认 GORM store，
//     进程内恒跑（Kotlin localiam 执行位的对偶）；
//   - 远端行：对真实远端身份服务端跑（环境门控，环境变量三件套由执行位
//     自定）——未配置时显式 t.Skip，报告可见 skip，绝不假绿（Kotlin 侧
//     TCK harness assumption 门控的对偶）。
//
// 本包只依赖 api 契约与标准库（iam 不得 import base/rest 的仓级铁律在本包
// 同样成立）；自实现 api.Service 的宿主也可复用本套件锁自己的实现。
//
// 缺席声明（spec §7.1，对齐 Kotlin supportsXxx() 钩子）：能力面缺席不是静默
// 跳过——套件锁死「缺席必须类型化 501（api.ErrNotImplemented）拒绝」，
// 「不支持」本身是显式契约行为；未声明缺席即按全量契约锁死。
package contract

import (
	"context"
	"errors"
	"testing"
	"time"

	api "code.zhenbei.tech/unilibs/iam/api"
)

// Site 是一次构造出的被测执行位：api.Service + 行为用例需要的操作钩子。
// 钩子缺席（nil）时对应子句显式跳过，不静默改写断言。
type Site struct {
	Service api.Service
	// SetStatus 可选：把身份置为给定状态（执法类断言「禁用 → 403」需要；
	// api.Service 面不暴露状态写，属管理面语义，由执行位以自家通道提供）。
	// nil = 相关子句 t.Skip。
	SetStatus func(t *testing.T, identityID, status string)
}

// MFAScenario 是 MFA 门用例的场景素材（远端执行位对真实服务端需要 MFA 已
// enroll 的真实账号与当前动态码；local 内核执行位置 nil——结构性缺席，自
// 2026-10 MFA 批次起 local 另有 local+MFA 执行位以固定密钥 + 钉死时钟供
// 确定性素材，见 local/contract_test.go）。
type MFAScenario struct {
	Identifier string // MFA 已 enroll 的账号标识
	Password   string // 该账号口令
	Code       string // 当前动态码
	// SkipReason 非空 = 素材未配置（环境门控）：该用例显式 skip，非假绿。
	// 与 Fixture.MFA == nil（结构性缺席，锁死 501）严格区分。
	SkipReason string
}

// TenantSelectionScenario 是多租户选择门用例的场景素材（需持多条活跃成员
// 关系、登录触发 tenant_selection 门的真实账号）。
type TenantSelectionScenario struct {
	Identifier string // 多租户账号标识
	Password   string // 该账号口令
	TenantCode string // 选择登录的目标租户编码
	SkipReason string // 非空 = 素材未配置：显式 skip，非假绿
}

// Fixture 是契约套件的执行位声明（对齐 Kotlin 契约基类的抽象钩子 + spec §7.1
// 缺席声明）。能力面布尔缺省 false：未显式点亮即按「结构性缺席」锁死 501——
// 未声明的执行位不可能意外通过行为断言。
type Fixture struct {
	// Name 是执行位名（skip / 失败消息定位用，如 "local" / "remote"）。
	Name string
	// New 每个用例独立构造执行位（状态不串扰；目录计数等断言依赖全新执行位；
	// 对真实服务端的执行位，用例标识以 tck- 前缀随机后缀隔离）。
	New func(t *testing.T) *Site

	// ---- 能力面声明：true = 行为断言全量执行；false = 结构性缺席，
	// 锁死类型化 501（绝不静默成功/降级）----
	SupportsRoleGovernance  bool // AssignRoles / ListRoleNames
	SupportsExchangeSession bool // ExchangeSession（外部身份兑换信任缝）
	SupportsEnsureIdentity  bool // EnsureIdentity（外部身份静默建档信任缝）

	// LogoutRevokes 声明 Logout 是否吊销会话令牌：opaque 可吊销（true，
	// 断言登出后 Verify 401）；jwt / 远端 JWT 无本地吊销（false，子句显式
	// skip——吊销权威在服务端 jti 黑名单，是文档化差异不是缺陷）。
	LogoutRevokes bool

	// MFA / TenantSelection：nil = 能力面结构性缺席（锁死 501）；非 nil 且
	// SkipReason 非空 = 面在位但素材未配置（显式 skip）；非 nil 且素材齐 =
	// 行为断言全量执行。
	MFA             *MFAScenario
	TenantSelection *TenantSelectionScenario
}

// RunServiceSuite 是双执行位的常规入口：身份目录 / 凭证会话 / 能力面三个
// 分面套件各构造独立执行位执行，合计覆盖 api.Service 全部 17 方法的主链路
// （Register/Count/Login/Verify/Logout/Get/GetByIdentifier/ListByIDs/
// UpdateProfile/ChangePassword/ResetPassword + 五个能力面方法）。
// EIAM/Org/Machine 扩展面（api.EIAMService 等）不在本套件范围（后续批次）。
func RunServiceSuite(t *testing.T, f *Fixture) {
	t.Helper()
	t.Run("identity", func(t *testing.T) { RunIdentitySuite(t, f) })
	t.Run("credential", func(t *testing.T) { RunCredentialSuite(t, f) })
	t.Run("capability", func(t *testing.T) { RunCapabilitySuite(t, f) })
}

// ==================== 套件内共用的小件 ====================

// uid 生成用例唯一标识（真实服务端行以 tck- 前缀隔离数据）。
func uid(prefix string) string {
	return "tck-" + prefix + "-" + api.NewUUID()[:8]
}

const (
	registerPassword = "tck-register-pass"
	oldPassword      = "tck-old-pass"
	newPassword      = "tck-new-pass"
	adminPassword    = "tck-admin-pass"
)

// wantStatus 断言错误码口径（code = HTTP 状态码）。
func wantStatus(t *testing.T, err error, want int, what string) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s = nil, want %d", what, want)
	}
	if got := api.StatusCode(err); got != want {
		t.Fatalf("%s = %v, want %d", what, err, want)
	}
}

// wantNotImplemented 锁死能力缺席的既定形态：类型化 ErrNotImplemented（501）。
// 「不支持」必须显式拒绝——静默成功是假绿，换错误码是口径漂移，两者都算违约。
func wantNotImplemented(t *testing.T, err error, what string) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s = nil, want 501 ErrNotImplemented（缺席必须类型化拒绝，静默成功即假绿）", what)
	}
	if !errors.Is(err, api.ErrNotImplemented) || api.StatusCode(err) != 501 {
		t.Fatalf("%s = %v, want 501 ErrNotImplemented", what, err)
	}
}

// mustRegister 建档（行为用例的操作数）。
func mustRegister(t *testing.T, svc api.Service, identifier string) *api.Identity {
	t.Helper()
	id, err := svc.Register(context.Background(), &api.RegisterRequest{
		Identifier: identifier, Password: registerPassword, DisplayName: "TCK 用户",
	})
	if err != nil {
		t.Fatalf("register %q: %v", identifier, err)
	}
	return id
}

// mustLogin 登录（行为用例的操作数）。
func mustLogin(t *testing.T, svc api.Service, identifier, password string) *api.Session {
	t.Helper()
	sess, err := svc.Login(context.Background(), &api.LoginRequest{Identifier: identifier, Password: password})
	if err != nil {
		t.Fatalf("login %q: %v", identifier, err)
	}
	return sess
}

// wantSessionShape 会话产物形状（登录/换发共用口径）：token 非空、未过期、
// Principal 已随行且归属建档身份。
func wantSessionShape(t *testing.T, sess *api.Session, identityID, what string) {
	t.Helper()
	if sess.Token == "" {
		t.Fatalf("%s token 为空", what)
	}
	if !sess.ExpiresAt.After(time.Now()) {
		t.Fatalf("%s 过期时刻 %v 不在未来", what, sess.ExpiresAt)
	}
	if sess.Principal == nil || sess.Principal.Identity.ID != identityID {
		t.Fatalf("%s principal = %+v, want identity %q", what, sess.Principal, identityID)
	}
}
