package api

import (
	"context"
	"time"
)

// Tenant 是 kit 的最小租户注册表（企业模型本体留给业务侧，kit 只持 join key）。
// Code 是全局唯一的 join key，对齐远端身份服务端的 tenant_code claim；EIAM（企业员工）与
// CIAM（消费者）的边界由装配表达：未装配租户存储 = CIAM 内核（无租户上下文），
// 装配后 backend_tier ∈ {enterprise, workspace} 的账号在登录时过成员门（§DESIGN-EIAM 4.2）。
type Tenant struct {
	Code      string    `json:"code"` // join key，对齐远端身份服务端的 tenant_code claim
	Name      string    `json:"name"`
	Status    string    `json:"status"` // enabled | disabled
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

const (
	TenantStatusEnabled  = "enabled"
	TenantStatusDisabled = "disabled"
	MemberStatusActive   = "active"
	MemberStatusDisabled = "disabled"
	MemberTypeStandard   = "standard" // 远端服务端 STANDARD
	MemberTypeAdmin      = "admin"    // 远端服务端 ADMIN（企业管理员判定的事实源：
	//                                  持 admin 成员类型，而非 identity 上的 boolean）
	MemberTypeExternal = "external" // 远端服务端 EXTERNAL
)

// Member 是"身份 × 租户"的成员关系行（远端身份服务端 Membership 的 kit 投影；多企业身份
// 按 identity + 多条 membership 建模，业务数据永不跨租户合并）。
type Member struct {
	IdentityID string    `json:"identity_id"`
	TenantCode string    `json:"tenant_code"`
	MemberType string    `json:"member_type"`
	Status     string    `json:"status"`
	IsPrimary  bool      `json:"is_primary"`
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at"`
}

// TenantStore 是租户注册表存储。实现必须把"记录不存在/唯一冲突"分别归一为
// ErrNotFound / ErrConflict（与 IdentityStore 同款纪律）。
type TenantStore interface {
	Create(ctx context.Context, t *Tenant) error                 // code 冲突 → ErrConflict
	GetByCode(ctx context.Context, code string) (*Tenant, error) // 缺 → ErrNotFound
	List(ctx context.Context) ([]*Tenant, error)                 // 量级小，不分页
	SetStatus(ctx context.Context, code, status string) error
}

// MemberStore 是"身份 × 租户"成员关系存储。
type MemberStore interface {
	// Upsert 幂等挂成员关系：UNIQUE(identity_id, tenant_code)；已存在时仅更新
	// member_type/is_primary，既有 status 不被覆写（停用语义归 SetMemberStatus）。
	Upsert(ctx context.Context, m *Member) error
	Get(ctx context.Context, identityID, tenantCode string) (*Member, error) // 缺 → ErrNotFound
	SetStatus(ctx context.Context, identityID, tenantCode, status string) error
	ListByTenant(ctx context.Context, tenantCode string, offset, limit int) ([]*Member, int64, error)
	ListByIdentity(ctx context.Context, identityID string) ([]*Member, error)
	// ListActiveTenantRefs 返回身份的全部活跃成员租户（切换器候选，按 is_primary
	// 优先）："活跃"= 成员关系 active 且租户 enabled——停用的租户不是合法的登录
	// 候选（租户级禁用在登录门与候选集两处同时执法）。返回 TenantRef 的
	// ID/Name 取租户行（logo 缺省空串）。
	ListActiveTenantRefs(ctx context.Context, identityID string) ([]TenantRef, error)
}

// PendingTokenStore 是挑战态一次性中间凭证存储（selection_token；mfa_token
// 自 2026-10 MFA 批次起复用本表）。语义：消费即焚——验证对错都删（防重放
// 枚举）。
type PendingTokenStore interface {
	Issue(ctx context.Context, kind string, payload []byte, ttl time.Duration) (string, error)
	// Consume 原子取出并删除；不存在/已消费/已过期 → ErrNotFound。
	Consume(ctx context.Context, token string) (kind string, payload []byte, err error)
}

const PendingKindTenantSelection = "tenant_selection"

// PendingKindMFA 是 MFA 挑战态的 kind 值（local TOTP 批次，2026-10）：Login
// 类缝对 totp_enabled 账号下发的一次性挑战，payload 冻结「本应签发」的会话
// 参数（identity_id/tier/tenant_code/data_scope/permission_codes），VerifyMFA
// 验码通过后按冻结参数换发正式会话（不二次解析，对齐 Kotlin 挑战语义）。
const PendingKindMFA = "mfa"
