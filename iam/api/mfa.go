package api

import (
	"context"
)

// MFA 自管理扩展面（2026-10 MFA 批次，对齐 Kotlin MfaCapability 的
// setup/enable/disable 三动词——verifyChallenge 在 kit 侧是 api.Service 的
// 既有方法 VerifyMFA，不重复开口）。
//
// 接口满足形态沿用扩展接口纪律（EIAMService/OrgService/AuditService 先例）：
// 方法恒定义在 *localiam.Engine 上——svc.(api.MFAService) 类型断言对 local 工厂
// 产物恒成功；装配与否由方法运行时行为表达：localiam.WithMFA 未装配（TotpStore/
// PendingTokenStore 任一缺席）→ ErrNotImplemented（501，绝不静默降级）。
// 远端模式不实现本接口（断言失败即缺席：MFA 自管理权威在远端身份服务端侧，
// 二次验证走既有 api.Service.VerifyMFA）。
//
// Kotlin 的 supported() 探测在 Go 侧由类型断言 + 501 表达（同 EIAMService
// 口径）。
type MFAService interface {
	// SetupMFA 发起 MFA 登记：生成 TOTP 密钥（暂存但未启用），返回登记物料
	//（Base32 密钥供降级手工录入 + otpauth URI 供认证器扫码导入）。
	// 已启用 → 400（换密钥须先 DisableMFA）；身份不存在 → ErrNotFound。
	SetupMFA(ctx context.Context, identityID string) (*MFAEnrollment, error)
	// EnableMFA 确认启用：以认证器动态码确认密钥在位后生效（启用前 setup
	// 物料不生效，防半启用状态被锁死）。
	// 未 setup → 400；动态码不符 → 400；已启用 → 400；未装配 → 501。
	EnableMFA(ctx context.Context, identityID, code string) error
	// DisableMFA 解除 MFA（需动态码确认）：停用连密钥一起清（下次启用从
	// 干净 setup 开始）。
	// 未启用 → 400；动态码不符 → 400；未装配 → 501。
	DisableMFA(ctx context.Context, identityID, code string) error
	// MFAStatus 返回身份的 MFA 启用状态（对齐 Kotlin mfaStatus——账号安全
	// 设置页的展示面）。身份不存在 → ErrNotFound；未装配 → 501。
	MFAStatus(ctx context.Context, identityID string) (*MFAStatus, error)
}

// MFAEnrollment 是 MFA 登记物料（对齐 Kotlin MfaEnrollment record：setup 的
// 返回形状）。
type MFAEnrollment struct {
	// Secret 是 Base32 编码的 TOTP 密钥（RFC 4648 无填充，20 字节 → 32 字符），
	// 供降级手工录入。
	Secret string `json:"secret"`
	// OtpauthURI 是标准迁移二维码内容（otpauth://totp/...），前端渲染扫码
	// 导入；issuer 来自 localiam.Config.MFAIssuer。
	OtpauthURI string `json:"otpauth_uri"`
}

// MFAStatus 是 MFA 状态查询的返回形状（对齐 Kotlin MfaStatusResp）。
type MFAStatus struct {
	Enabled bool `json:"enabled"`
}
