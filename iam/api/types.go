package api

import "time"

// Identity 是 IAM 的通用身份（认证凭证 + 基础身份）。Identifier 是全局唯一的
// 登录标识，格式由宿主项目约定（如手机号）；Attributes 是不透明扩展袋，宿主
// 可把自有字段（如 phone_code、nickname）放进来随身份一起存取。
type Identity struct {
	ID          string         `json:"id"`
	Identifier  string         `json:"identifier"`
	DisplayName string         `json:"display_name"`
	Email       string         `json:"email"`
	Phone       string         `json:"phone"`
	Avatar      string         `json:"avatar"`
	Status      string         `json:"status"`
	Attributes  map[string]any `json:"attributes,omitempty"`
}

// StatusNormal 是活跃身份的约定状态值；其余状态一律禁止登录。
const StatusNormal = "normal"

// Principal 是"已认证主体"：身份 + 会话 + 权限码，
// 是两种模式下鉴权方（中间件/守卫）统一消费的边界类型——令牌从哪来不影响它。
type Principal struct {
	Identity
	// SessionID 是会话标识：opaque 模式即令牌对应会话行；远端模式取 JWT 的 jti。
	SessionID string
	// PermissionCodes 是该主体的权限码。local 模式在登录时解析并冻结进会话；
	// 远端模式取 JWT permissions claim，缺省时查服务端权限面（缓存、失败关闭）。
	PermissionCodes []string
	// ---- EIAM 扩展（2026-10，DESIGN-EIAM §2.1）：空串 = 未启用/缺省语义，
	// 既有断言不受影响 ----
	// Tier 是会话的管理面层级（路由准入用，与权限码正交）。空 = 不分层（内核模式）。
	Tier string `json:"tier,omitempty"`
	// TenantCode 是会话钉死的租户（企业上下文唯一来源，业务 handler 不得接受
	// 客户端传入的租户参数）。空 = 无租户上下文（平台/单租户内核）。
	TenantCode string `json:"tenant_code,omitempty"`
	// DataScope 是登录时冻结的数据范围（wire 小写：all/dept_and_sub/dept_only/
	// self/custom）。空 = all（缺省兜底，对齐远端服务端 dataScope=1）。
	DataScope string `json:"data_scope,omitempty"`
	// PrincipalType 是主体类型：user（缺省，兼容既有会话）/ machine
	// （client_credentials 或 local service-account）/ agent（挂 active Agent
	// 登记行的机器会话升级变体，仍落 machine 语义）。
	PrincipalType string `json:"principal_type,omitempty"`
}

// 主体类型常量（Principal.PrincipalType）。空串按 user 语义处理（既有会话兼容）。
// 命名差异备忘：Kotlin 侧 PrincipalType code 为 human/machine/agent（Go 的 user
// ↔ Kotlin human），agent 判别语义对齐 Kotlin PrincipalType.AGENT——机器身份
// 挂 active 登记行的升级变体，仍落 machine 语义（机器分流/判权口径不变）。
const (
	PrincipalTypeUser    = "user"
	PrincipalTypeMachine = "machine"
	// PrincipalTypeAgent 是带 active Agent 登记行的机器会话（LoginMachine 在
	// 登记行全部 registered 时升级签发；远端模式透传 claim principal_type=
	// agent）。机器语义的超集：Verify 分流、Tier/DataScope 口径与 machine 同款，
	// 消费方按此一票判别做 agent 专属策略/审计。
	PrincipalTypeAgent = "agent"
)

// Session 是一次登录的产物。token 形态随模式而定：
// local opaque = 不透明 UUID；远端 = 远端身份服务端签发的 JWT（透传给前端）。
type Session struct {
	Token     string    `json:"token"`
	ExpiresAt time.Time `json:"expires_at"`
	// Principal 携带登录解析出的身份与权限码；不直接序列化（宿主映射自家 DTO）。
	Principal *Principal `json:"-"`
}

// LoginRequest 登录请求。TenantCode 是可选的租户偏好 hint（EIAM 多租户门，
// DESIGN-EIAM §2.8/§4.6）：装配租户扩展且账号持多条活跃成员关系时，hint 命中
// 活跃成员集则静默进入该租户；未命中/为空则按门的缺省规则（唯一成员静默进入、
// 多成员下发 PendingError{tenant_selection_required}）。错误的 hint 被忽略，
// 不构成拒绝。未装配租户扩展时该字段无效果（CIAM 内核）。
type LoginRequest struct {
	Identifier string `json:"identifier"`
	Password   string `json:"password"`
	TenantCode string `json:"tenant_code,omitempty"` // 租户偏好 hint（非强绑定）
}

type RegisterRequest struct {
	Identifier  string         `json:"identifier"`
	Password    string         `json:"password"`
	DisplayName string         `json:"display_name"`
	Email       string         `json:"email"`
	Phone       string         `json:"phone"`
	Avatar      string         `json:"avatar"`
	Attributes  map[string]any `json:"attributes,omitempty"`
	// Identifiers 同批挂载的扩展登录标识（多标识，DESIGN-EIAM §2.5）：经
	// Login/ExchangeSession 的二级解析（phone > email > 其余按注册序）可达。
	// 依赖 IdentifierStore 装配（localiam.WithIdentifiers），未装配时携带非空
	// 列表 → 501（不静默丢弃）；任一标识跨键空间冲突 → ErrConflict。
	Identifiers []Identifier `json:"identifiers,omitempty"`
}

// UpdateProfileRequest 指针字段 nil = 不改；Attributes 非 nil 时浅合并进既有扩展袋。
type UpdateProfileRequest struct {
	DisplayName *string        `json:"display_name"`
	Email       *string        `json:"email"`
	Phone       *string        `json:"phone"`
	Avatar      *string        `json:"avatar"`
	Attributes  map[string]any `json:"attributes,omitempty"`
}

type ChangePasswordRequest struct {
	OldPassword string `json:"old_password"`
	NewPassword string `json:"new_password"`
}

// EnsureIdentityRequest 是外部身份静默建档的请求：Identifier 为宿主自验外部
// 凭证后得到的稳定标识（如微信 openid），其余字段仅用于建档与空缺回填，不覆盖
// 既有值。与 RegisterRequest 不同，这里没有 Password——建档身份不设本地口令。
type EnsureIdentityRequest struct {
	Identifier  string         `json:"identifier"`
	DisplayName string         `json:"display_name"`
	Avatar      string         `json:"avatar"`
	Attributes  map[string]any `json:"attributes,omitempty"`
}

// SelectTenantRequest 是多租户选择登录的请求（远端模式：Login 被
// PendingError{Kind: tenant_selection_required} 拦截后调用）。两条路径二选一：
//   - 免密路径：SelectionToken（登录响应下发的一次性中间凭证）+ Identifier
//     （服务端强制：免密必须携带 identifier）+ TenantCode；
//   - 密码重登路径：Identifier + Password + TenantCode。
//
// SpaceCode 可选，指定目标租户内空间。
type SelectTenantRequest struct {
	Identifier     string `json:"identifier"`
	Password       string `json:"password"`
	TenantCode     string `json:"tenant_code"`
	SpaceCode      string `json:"space_code"`
	SelectionToken string `json:"selection_token"`
}
