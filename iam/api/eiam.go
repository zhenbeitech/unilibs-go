package api

import (
	"context"
)

// EIAMService 是 Service 的企业 IAM 扩展面（DESIGN-EIAM §2.8）。
// 接口满足是静态的：EIAM 方法恒定义在 *localiam.Engine / 远端适配实现上，
// 因此 `svc.(api.EIAMService)` 类型断言对工厂产物恒成功——装配与否不由断言
// 表达，由方法运行时行为表达：未装配对应扩展依赖时方法返回 ErrNotImplemented
// （501，与既有 AssignRoles 未装角色存储返回 501 的先例一致）。宿主探测写法
// `if e, ok := svc.(api.EIAMService); ok` 用于区分"实现方是否提供该能力面"
// （自实现 Service 的第三方不提供），不用于区分装配与否。
//
// 接口随实现批次生长（DESIGN-EIAM §7）：本批交付租户与成员段；多标识/
// 数据范围/tier 化登录/机器身份/Agent 段随各自批次并入——只增方法，不改
// 既有方法签名（与 api.Service 的纪律一致）。
type EIAMService interface {
	// ---- 租户 ----
	// 租户治理四方法（CreateTenant/GetTenant/ListTenants/SetTenantStatus）：
	// local 实现 iam_tenants；远端实现恒 501——租户治理属系统凭据面
	// （系统级凭据在远端部署架构下不可达，DESIGN-EIAM §5 凭据面边界），
	// 远端部署下租户治理走远端身份服务端的平台运营面。
	// CreateTenant 建租户（code 全局唯一）。
	CreateTenant(ctx context.Context, req *TenantRequest) (*Tenant, error)
	GetTenant(ctx context.Context, code string) (*Tenant, error)
	ListTenants(ctx context.Context) ([]*Tenant, error)
	SetTenantStatus(ctx context.Context, code, status string) error

	// ---- 成员 ----
	// EnsureMember 幂等建档+挂租户：身份不存在 → 创建（空口令摘要，Login 恒 401，
	// 与 EnsureIdentity 同款信任缝）+ membership；已存在 → 回填空缺字段 + 幂等
	// membership。建档身份的 backend_tier 空缺时回填 enterprise（员工账号过
	// 登录成员门）。可选 identifiers 列表同批挂标识（依赖 IdentifierStore，
	// 未装配时携带 → 501，不静默丢弃）。
	EnsureMember(ctx context.Context, req *EnsureMemberRequest) (*Member, error)
	// SetMemberStatus 停用保留标识（setActive 语义）：disabled 后该身份在目标
	// 租户的既有会话于下次 Verify 被拒（403）。
	SetMemberStatus(ctx context.Context, identityID, tenantCode, status string) error
	// ListMembers 分页列出租户成员（page 1 起，size 缺省 20、上限 100）。
	ListMembers(ctx context.Context, tenantCode string, page, size int) (*MemberPage, error)
	// ListTenantOptions 返回 identifier（手机号等自然键）可达的全部活跃租户
	// （企业切换器候选；不存在与跨租户探测同响应，不泄露存在性）。
	ListTenantOptions(ctx context.Context, identifier string) ([]TenantRef, error)
	// SwitchTenant 会话钉死单租户，切换即换发：opaque 模式作废旧 token（删会话行）
	// 再签发目标租户会话；jwt 模式仅换发（无吊销，DESIGN-EIAM §4.5 文档化差异）。
	// token 必须是当前有效会话；目标租户必须在该身份的活跃成员集中。
	SwitchTenant(ctx context.Context, token, tenantCode string) (*Session, error)

	// ---- 数据范围（挂角色）----
	SetRoleScope(ctx context.Context, roleName string, scope *RoleScope) error
	GetRoleScope(ctx context.Context, roleName string) (*RoleScope, error)

	// ---- tier 化登录（隐含 tier 来自宿主路由层）----
	// LoginInTier 与 Login 语义一致，差异（收紧口径见 DESIGN-EIAM §2.2/§4.6，
	// 防 fail-open）：请求 Tier 为 platform/enterprise/workspace 时身份行
	// backend_tier 必须相等（mismatch 或身份行为空 → 403；空 backend_tier 只
	// 允许 TierUser/不带 tier）；Tier 为 user/空时不校验 backend_tier（空分层
	// 账号与分层账号均可进，会话 tier 取端点隐含值——tier 是会话属性）。未知
	// tier 值 → 400。多租户门与 Login 同款（门按身份行 backend_tier 判定员工
	// 归属）；TenantCode 是偏好 hint（内嵌 LoginRequest 的字段）：命中唯一活跃
	// 成员关系静默进入，多成员关系下发 PendingError{tenant_selection_required}
	// （SelectionToken 一次性，候选集含全部活跃租户），过期/错误 hint 被忽略
	// 不拒绝。权限码与数据范围随会话冻结（tenant 会话才冻结 DataScope）。
	LoginInTier(ctx context.Context, req *TieredLoginRequest) (*Session, error)

	// ---- 多标识（DESIGN-EIAM §2.5/§4.3）----
	// LinkIdentifier 给既有身份挂一条 (type,value) 登录标识：跨键空间双向查重
	//（详见 api.IdentifierStore.Link 契约）；identity 不存在 → 404。
	LinkIdentifier(ctx context.Context, identityID string, ident Identifier) error
	// UnlinkIdentifier 摘除一条标识；phone 型摘除后主标识列为同值时一并清空
	//（详见 api.IdentifierStore.Unlink 契约）。
	UnlinkIdentifier(ctx context.Context, identityID, idType, value string) error
	// ListIdentifiers 平铺某身份的全部登录标识（主标识列不在其中）。
	ListIdentifiers(ctx context.Context, identityID string) ([]Identifier, error)

	// ---- 机器身份（service-account，DESIGN-EIAM §2.7/§4.8）----
	// RegisterMachine 建 service-account，返回一次性明文 client_secret（服务端
	// 只存 bcrypt 摘要；再次获取只能 Rotate）。ClientID 空 = 服务端生成
	// （agent- 前缀）；冲突 → ErrConflict。
	RegisterMachine(ctx context.Context, req *MachineRequest) (*MachineCredentials, error)
	// RotateMachineSecret 轮换 secret：旧 secret 立即失效（不吊销既有会话；
	// 会话执法走 machine 状态面），返回新的一次性明文。
	RotateMachineSecret(ctx context.Context, clientID string) (string, error)
	// SetMachineStatus 状态机迁移（active ⇄ suspended；active|suspended →
	// retired 终态；非法迁移 → 400）。retire 同批作废该机器全部 opaque 会话。
	SetMachineStatus(ctx context.Context, clientID, status string) error
	// LoginMachine client_credentials 语义：client_id/secret 任一错误 → 401
	// （不泄露存在性）；status 非 active → 403；该机器挂有 agent 登记行且
	// aic_status != registered → 403 fail-closed（无登记行的普通
	// service-account 放行）。签发会话 Principal.PrincipalType=machine、
	// Tier=req.Tier（缺省 machine 行的 tier）。
	LoginMachine(ctx context.Context, req *MachineLoginRequest) (*Session, error)

	// ---- Agent（AIC 登记）----
	// RegisterAgent 登记 AIC（缺省 registered；对接 agent 身份登记服务端
	// 审核流可传 pending）。local 端只做格式校验：OID 串、≤64、entity 必带
	// 非空 ontology_aic；段级结构校验（L1~L8 一致、L9=0/≠0、issuer 取 L6 段
	// 缺省）是 agent 身份登记服务端/GB-T 44AC 领域规则，kit 不二次实现——
	// 远端侧由远端身份服务端校验，local 端登记场景不充当 AIC 权威。
	// aic 冲突 → ErrConflict。
	RegisterAgent(ctx context.Context, req *AgentRequest) (*AgentIdentity, error)
	GetAgentByAIC(ctx context.Context, aic string) (*AgentIdentity, error)
	// SuspendAgent registered → suspended；ResumeAgent pending|suspended →
	// registered；RevokeAgent → revoked（终态，不可逆；retire 后同名 aic
	// 不可复用，唯一索引天然拦截）。
	SuspendAgent(ctx context.Context, aic string) (*AgentIdentity, error)
	ResumeAgent(ctx context.Context, aic string) (*AgentIdentity, error)
	RevokeAgent(ctx context.Context, aic string) (*AgentIdentity, error)
}

// TenantRequest 是建租户请求：Code 全局唯一（join key），Name 展示名。
type TenantRequest struct {
	Code string `json:"code"`
	Name string `json:"name"`
}

// EnsureMemberRequest 是成员建档+挂租户请求：Identifier 为建档主标识（命中既有
// 身份则回填空缺，未命中以空口令摘要建档）；TenantCode 目标租户；MemberType
// 缺省 standard。Identifiers 为同批挂载的扩展标识（依赖 IdentifierStore 装配）。
type EnsureMemberRequest struct {
	Identifier  string         `json:"identifier"` // 主标识（建档键）
	TenantCode  string         `json:"tenant_code"`
	MemberType  string         `json:"member_type"` // 缺省 standard
	DisplayName string         `json:"display_name,omitempty"`
	Email       string         `json:"email,omitempty"`
	Phone       string         `json:"phone,omitempty"`
	Avatar      string         `json:"avatar,omitempty"`
	Attributes  map[string]any `json:"attributes,omitempty"`
	Identifiers []Identifier   `json:"identifiers,omitempty"` // 同批挂标识
}

// MemberPage 是 kit 自带的成员分页信封（不依赖宿主 REST 基座；形态即通用的
// {data, pagination} 列表信封）。
type MemberPage struct {
	Members []*Member     `json:"data"`
	Page    *PageMetadata `json:"pagination"`
}

// PageMetadata 是分页元数据（page 1 起）。
type PageMetadata struct {
	Total   int64 `json:"total"`
	Size    int64 `json:"size"`
	Current int64 `json:"current"`
	Pages   int64 `json:"pages"`
}

// TieredLoginRequest 是 tier 化登录请求：内嵌既有 LoginRequest（identifier/
// password/tenant_code hint——TenantCode 已并入 LoginRequest（批次一），内嵌即得，
// 与 DESIGN-EIAM §2.8 原 TieredLoginRequest 的独立 TenantCode 字段同 wire 形状，
// 避免同 tag 遮蔽），Tier 是端点隐含层级（宿主路由层传入，非客户端自报可信）。
type TieredLoginRequest struct {
	LoginRequest
	Tier string `json:"tier,omitempty"` // 端点隐含层级：platform|enterprise|workspace|user|空
}
