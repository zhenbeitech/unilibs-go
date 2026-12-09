package api

import (
	"context"
	"time"
)

// Org 是组织架构节点，恒属单一租户。存储模型是单表邻接树（parent_id 自指，
// DESIGN-EIAM §2.6：企业内组织量级小，树由全量平铺在服务层内存拼装）；
// 子树/环检测经内存遍历，等价提供物化路径的查询语义。
type Org struct {
	ID         string    `json:"id"`
	TenantCode string    `json:"tenant_code"`
	ParentID   string    `json:"parent_id,omitempty"` // 空 = 根
	Name       string    `json:"name"`
	Code       string    `json:"code,omitempty"`
	SortOrder  int       `json:"sort_order"`
	Status     string    `json:"status"` // active | disabled
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at"`
}

// 组织节点状态。
const (
	OrgStatusActive   = "active"
	OrgStatusDisabled = "disabled"
)

// OrgMember 是组织挂载行（多对多：一人可挂多节点）。
type OrgMember struct {
	OrgID      string    `json:"org_id"`
	IdentityID string    `json:"identity_id"`
	Active     bool      `json:"active"`
	CreatedAt  time.Time `json:"created_at"`
}

// OrgStore 是组织节点的持久化契约。实现必须把"记录不存在/唯一冲突"分别归一为
// ErrNotFound / ErrConflict（与 IdentityStore 同款纪律）。
type OrgStore interface {
	Create(ctx context.Context, o *Org) error
	Get(ctx context.Context, orgID string) (*Org, error)
	// Update 白名单：name/code/sort_order/status。
	Update(ctx context.Context, orgID string, fields map[string]any) error
	Delete(ctx context.Context, orgID string) error
	ListByTenant(ctx context.Context, tenantCode string) ([]*Org, error) // 全量平铺
}

// OrgMemberStore 是组织挂载关系的持久化契约。
type OrgMemberStore interface {
	// Replace 整体替换成员：逐个校验 identity 归属同租户
	// （活跃成员关系），跨租户/非成员 → ErrBadRequest。
	Replace(ctx context.Context, orgID string, identityIDs []string, tenantCode string) error
	ListMembers(ctx context.Context, orgID string) ([]OrgMember, error)
	ListOrgsOfIdentity(ctx context.Context, tenantCode, identityID string) ([]string, error)
}

// OrgService 是组织域服务（树守卫在 local 实现层内存执行，DESIGN-EIAM §4.7）。
// 接口满足是静态的：方法恒定义在 *localiam.Engine 上；未装配 org 存储时方法返回
// ErrNotImplemented（501）。
type OrgService interface {
	CreateOrg(ctx context.Context, req *OrgRequest) (*Org, error) // 父须同租户
	UpdateOrg(ctx context.Context, orgID string, req *OrgUpdate) (*Org, error)
	MoveOrg(ctx context.Context, orgID, newParentID string) (*Org, error) // 环检测（上溯）
	DeleteOrg(ctx context.Context, orgID string) error                    // 仅叶子（无子无成员）
	ListOrgs(ctx context.Context, tenantCode string) ([]*Org, error)      // 平铺；树由前端拼
	SetOrgMembers(ctx context.Context, orgID string, identityIDs []string) error
	ListOrgMembers(ctx context.Context, orgID string) ([]OrgMember, error)
}

// OrgRequest 是建组织节点请求。
type OrgRequest struct {
	TenantCode string `json:"tenant_code"`
	ParentID   string `json:"parent_id,omitempty"`
	Name       string `json:"name"`
	Code       string `json:"code,omitempty"`
	SortOrder  int    `json:"sort_order"`
}

// OrgUpdate 是组织节点更新请求：指针字段 nil = 不改。
type OrgUpdate struct {
	Name      *string `json:"name,omitempty"`
	Code      *string `json:"code,omitempty"`
	SortOrder *int    `json:"sort_order,omitempty"`
	Status    *string `json:"status,omitempty"`
}
