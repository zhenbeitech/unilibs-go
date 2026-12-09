package local

import (
	"context"
	"time"

	api "code.zhenbei.tech/unilibs/iam/api"
)

func errConfig(msg string) error { return api.NewError(500, "iam config: "+msg) }

// Record 与 IdentityStore 的契约已上移到 api（Record/IdentityStore/CheckFields），
// 本包只保留 local 模式专属的存储契约与默认实现。

// RoleAssignmentStore 是"身份 → 角色"的多对多存储；角色本身的权限码由
// api.PermissionRegistry 静态定义，这里只存授权关系。
type RoleAssignmentStore interface {
	ListRoleNames(ctx context.Context, identityID string) ([]string, error)
	// SetRoleNames 全量替换某身份的角色集。
	SetRoleNames(ctx context.Context, identityID string, roleNames []string) error
}

// SessionRecord 是一条不透明会话，ID 即令牌本身。EIAM 扩展字段（DESIGN-EIAM
// §4.5）与权限码一起在签发时冻结进会话行：BackendTier/TenantCode/DataScope/
// PrincipalType，全部空串 = 旧行为。
type SessionRecord struct {
	ID              string
	IdentityID      string
	PermissionCodes []string
	BackendTier     string
	TenantCode      string
	DataScope       string
	PrincipalType   string
	CreatedAt       time.Time
	ExpiresAt       time.Time
}

// SessionStore 是不透明令牌的会话存储。
type SessionStore interface {
	Create(ctx context.Context, sess *SessionRecord) error
	// Get 返回未过期会话；不存在或已过期一律 api.ErrNotFound（过期行应顺带删除）。
	Get(ctx context.Context, token string) (*SessionRecord, error)
	// Delete 幂等删除。
	Delete(ctx context.Context, token string) error
	// DeleteByIdentity 吊销某身份的全部会话（全端踢出）。
	DeleteByIdentity(ctx context.Context, identityID string) error
}

// SessionToucher 是 SessionStore 的可选扩展：滑动续期用。OpaqueIssuer 经类型
// 断言持有它，sliding 开启且 store 支持时才生效。Touch 只改写未过期会话的
// 过期时刻；落盘失败由调用方忽略（续期不成功不阻断鉴权）。
type SessionToucher interface {
	TouchSession(ctx context.Context, token string, expiresAt time.Time) error
}

// PermissionResolver 是宿主自定义权限钩子：在注册表静态映射之外追加权限码
// （例如从业务库推导）。返回的错误会让登录/验签失败。
type PermissionResolver func(ctx context.Context, rec *api.Record) ([]string, error)

// NormalizeStoreErr 把"记录不存在/唯一冲突"归一为 api.ErrNotFound / api.ErrConflict，
// 供自备存储的宿主实现复用（唯一冲突除 gorm 翻译外再做方言字符串兜底：宿主的
// gorm.Open 可能未开 TranslateError，sqlite/pg/mysql 的原始错误文案各异）。
func NormalizeStoreErr(err error) error {
	if err == nil {
		return nil
	}
	return normalizeStoreErr(err)
}
