package api

import (
	"context"
	"time"
)

// ---- 审计出口（AuditSink/AuditEvent，2026-10 审计批次）----
// 语义对齐 Kotlin unilibs-iam 的 audit 包（Kotlin 侧同款契约）：
// 「谁在何时对何资源做了何事」的通用留痕——引擎与宿主的关键动作（凭证
// 签发/吊销、主体建档、PII 揭示等）经本出口留痕；宿主业务审计仍归宿主。

// AuditEvent 是审计事件六字段：{principalRef, tenant, action, targetRef,
// occurredAt, detail}。
type AuditEvent struct {
	// PrincipalRef 行为主体引用：人类会话 = 主体 uuid；机器会话 = clientId
	//（机器主体无 SubjectRef，故用开放字符串而非身份外键）。
	PrincipalRef string `json:"principal_ref"`
	// Tenant 事件租户归属；平台级事件（如平台超管跨租户查看）为 nil。
	// 落库侧投影 uuid/code 双列（tenant_uuid ← ID、tenant_code ← Code）。
	Tenant *TenantRef `json:"tenant,omitempty"`
	// Action 动作码（开放字符串，点分层惯例：pii.reveal、subject.merge 等；
	// 值集注册归实现/宿主）。
	Action string `json:"action"`
	// TargetRef 目标资源引用（uuid）；无明确目标资源的事件（如登录成功）为空串。
	TargetRef string `json:"target_ref,omitempty"`
	// OccurredAt 事件发生时刻（调用方提供；实现不得静默改写——留痕纪律）。
	// Kotlin 侧为非空 Instant，Go 以零值判缺失（合法事件必填）。
	OccurredAt time.Time `json:"occurred_at"`
	// Detail 自由文本补充；结构化富化由实现落盘侧自行扩展（不得反写本结构）。
	Detail string `json:"detail,omitempty"`
}

// AuditSink 是审计出口契约：append-only 落库面（local 默认实现
// iam_audit_logs；宿主可自备实现对接自家审计管道）。
//
// 契约条款（实现必须遵守）：
//   - 对合法事件 Record 必须落库，不得静默丢弃事件（审计丢行比业务报错更危险）；
//   - 不得改写事件字段（尤其 OccurredAt——事件自带时刻，非入库时钟）；
//   - 实现内部失败的兜底方式（同步重试/内部缓冲）由实现取舍，持久层异常
//     如实上抛——不得吞错装成功。
type AuditSink interface {
	// Record 落一条审计事件。入参事件不可变：实现落盘时的富化（endpoint、
	// 查看人等上下文补全）不得反写调用方对象。
	Record(ctx context.Context, event *AuditEvent) error
}

// AuditService 是 Service 的审计扩展面（类型断言模式，同 EIAMService/
// OrgService 先例）：方法恒定义在 *localiam.Engine / 远端适配实现上，
// svc.(api.AuditService) 断言对工厂产物恒成功；装配与否由方法运行时行为
// 表达——未装配 AuditSink（Deps/Option 零值）→ ErrNotImplemented（501，
// 与 AssignRoles 未装角色存储同款先例），绝不静默降级。
type AuditService interface {
	// RecordAudit 经引擎审计出口落一条事件（委托装配的 AuditSink；
	// 事件校验与落库语义见 AuditSink 契约）。
	RecordAudit(ctx context.Context, event *AuditEvent) error
}

// ---- PII 全号揭示（校权 + 留痕 + 回传原值，2026-10 审计批次）----
// 语义对齐 Kotlin unilibs-iam 的 PiiRevealCapability/PiiRevealEvent
//（等保 P1.5）：明文经调用方持有，能力只做校权 + 留痕 + 回传，不查询业务数据。

// PermissionCodePiiPhoneReveal 是 PII 全号揭示的判权码（字面值对齐 Kotlin
// LocalPermissionCodes.PHONE_REVEAL）。判权语义：查看人的 PermissionCodes
// （登录时经 PermissionRegistry 展开 + 宿主 Resolver 补充后冻结进会话）
// 含本码才可揭示；super_admin 的码展开发生在登录冻结时，本面不重复判。
// 宿主须把本码注册进角色（RegisterRole）才有人能通过判权。
const PermissionCodePiiPhoneReveal = "pii:phone-reveal"

// PiiRevealEvent 是 PII 全号揭示留痕事件：等保留痕四要素中「看了谁的什么」
// 的三段——SubjectType+SubjectUUID 定位被查看对象，Field 标识被查看字段
// （如 phone_number）。
//
// SubjectType 是开放字符串（宿主对象族 staff/customer/lead… 是 L1 注册值，
// 不进本契约枚举）。Tenant 是租户归属：平台超管跨租户查看时必须显式传入
// 被查看租户（否则按租户检索留痕会漏行），缺省回落查看人会话的 TenantCode。
//
// HTTPMethod/Path 是 endpoint 富化的显式形态：Kotlin 侧由实现从请求上下文
// （RequestContextHolder）自动补全；Go 无隐式请求上下文，改为调用方可选
// 传入——缺省落 "unknown"（对齐 Kotlin 无请求上下文时的降级值）。
type PiiRevealEvent struct {
	SubjectType string     `json:"subject_type"`
	SubjectUUID string     `json:"subject_uuid"`
	Field       string     `json:"field"`
	Tenant      *TenantRef `json:"tenant,omitempty"`
	HTTPMethod  string     `json:"http_method,omitempty"`
	Path        string     `json:"path,omitempty"`
}

// PiiRevealService 是 PII 全号揭示能力面（能力缺席三分法，对齐 Kotlin
// PiiRevealCapability）。
//
// 两语义严格分开（不伪装成掩码——伪装会让调用方误判成功）：
//   - 能力未装配（PiiRevealLogStore 零值）→ ErrNotImplemented（501）；
//   - 能力在位但无权（viewer 缺席或码集不含判权码）→ ErrForbidden（403），
//     且拒绝访问不写留痕（拒绝访问不产生「看了」事实）。
//
// Kotlin 的 supported() 探测在 Go 侧由类型断言 + 501 表达（同 EIAMService
// 口径：装配与否由方法运行时行为表达；调用方以 errors.Is(err,
// ErrNotImplemented) 判缺席后自行降级掩码展示——静默降级是调用方义务）。
type PiiRevealService interface {
	// RevealPii 全号揭示：校权 + 留痕 + 回传原值。viewer 是查看人主体
	//（宿主中间件 Verify 的产物，携带冻结的 PermissionCodes）；plaintext
	// 由调用方持有，原样回传。留痕失败不阻断业务（判权已通过的业务不被
	// 审计基础设施故障卡死）。
	RevealPii(ctx context.Context, viewer *Principal, event *PiiRevealEvent, plaintext string) (string, error)
}

// PiiRevealLog 是 PII 揭示留痕行（append-only；不记被查看的原文值）：
// 谁（IdentityID）/何时（CreatedAt）/看了谁的什么（SubjectType+
// SubjectUUID+Field）/经哪个端点（HTTPMethod+Path）。Status 是响应状态码
// （成功行恒 200；DENIED 行预留——判权失败本就不写留痕）。
type PiiRevealLog struct {
	TenantCode  string    `json:"tenant_code"`
	IdentityID  string    `json:"identity_id"`
	SubjectType string    `json:"subject_type"`
	SubjectUUID string    `json:"subject_uuid"`
	Field       string    `json:"field"`
	HTTPMethod  string    `json:"http_method"`
	Path        string    `json:"path"`
	Status      int       `json:"status"`
	CreatedAt   time.Time `json:"created_at"`
}

// PiiRevealLogStore 是 PII 揭示留痕的 append-only 存储契约（宿主可自备，
// local 默认实现 iam_pii_reveal_logs）。写失败的处置由能力实现决定——
// 留痕失败不阻断业务（见 PiiRevealService.RevealPii）。
type PiiRevealLogStore interface {
	// Append 追加一条留痕行（CreatedAt 由实现侧落库时钟填充）。
	Append(ctx context.Context, row *PiiRevealLog) error
}
