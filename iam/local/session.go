package local

import (
	"context"
	"errors"
	"time"

	"gorm.io/gorm"

	api "code.zhenbei.tech/unilibs/iam/api"
)

// SessionModel 是默认会话行，表 iam_sessions；ID 即不透明令牌本身。
// 后四列是 EIAM 扩展（0003）：登录时与权限码一起冻结的会话上下文，
// 全部空串 = 旧行为（不分层/无租户/all/user）。
type SessionModel struct {
	ID              string    `gorm:"primaryKey;size:64"`
	IdentityID      string    `gorm:"size:36;index"`
	PermissionCodes []string  `gorm:"serializer:json;column:permission_codes"`
	BackendTier     string    `gorm:"column:backend_tier;size:16;default:''"`
	TenantCode      string    `gorm:"column:tenant_code;size:64;default:''"`
	DataScope       string    `gorm:"column:data_scope;size:16;default:''"`
	PrincipalType   string    `gorm:"column:principal_type;size:16;default:''"`
	CreatedAt       time.Time `gorm:"column:created_at"`
	ExpiresAt       time.Time `gorm:"column:expires_at;index"`
}

func (SessionModel) TableName() string { return "iam_sessions" }

// GormSessionStore 是 SessionStore 的默认实现。
type GormSessionStore struct {
	db *gorm.DB
}

func NewGormSessionStore(db *gorm.DB) *GormSessionStore { return &GormSessionStore{db: db} }

func (s *GormSessionStore) Create(ctx context.Context, sess *SessionRecord) error {
	m := SessionModel{
		ID: sess.ID, IdentityID: sess.IdentityID, PermissionCodes: sess.PermissionCodes,
		BackendTier: sess.BackendTier, TenantCode: sess.TenantCode,
		DataScope: sess.DataScope, PrincipalType: sess.PrincipalType,
		CreatedAt: sess.CreatedAt, ExpiresAt: sess.ExpiresAt,
	}
	return normalizeStoreErr(s.db.WithContext(ctx).Create(&m).Error)
}

func (s *GormSessionStore) Get(ctx context.Context, token string) (*SessionRecord, error) {
	var m SessionModel
	if err := s.db.WithContext(ctx).First(&m, "id = ?", token).Error; err != nil {
		return nil, normalizeStoreErr(err)
	}
	// 过期即删（惰性清理），调用方拿到的是 ErrNotFound，与不存在同义。
	if !m.ExpiresAt.After(time.Now()) {
		_ = s.db.WithContext(ctx).Delete(&SessionModel{}, "id = ?", token).Error
		return nil, api.ErrNotFound
	}
	return &SessionRecord{
		ID: m.ID, IdentityID: m.IdentityID, PermissionCodes: m.PermissionCodes,
		BackendTier: m.BackendTier, TenantCode: m.TenantCode,
		DataScope: m.DataScope, PrincipalType: m.PrincipalType,
		CreatedAt: m.CreatedAt, ExpiresAt: m.ExpiresAt,
	}, nil
}

// TouchSession 滑动续期：把未过期会话的过期时刻改写为 expiresAt（调用方按
// now+TTL 计算）。仅命中未过期行；已过期行留给 Get 惰性清理。
//
// 过期守卫在 Go 侧按绝对时刻判定，不在 SQL 内做 "expires_at > ?" 比较：
// sqlite 方言（glebarez）把 time.Time 落成带时区后缀的文本，SQL 文本比较随
// 书写时区漂移——存量行经注入时钟写成 UTC 区、绑定参数落本机区时，未过期行
// 会被误判为不可续期（宿主 WithClock 注入 UTC 时钟即触发）。先读后写以绝对
// 时刻守卫，对任意方言/时区稳健；未知令牌幂等 nil，与旧守卫 0 行更新的可
// 观察行为一致。
func (s *GormSessionStore) TouchSession(ctx context.Context, token string, expiresAt time.Time) error {
	var m SessionModel
	if err := s.db.WithContext(ctx).First(&m, "id = ?", token).Error; err != nil {
		if errors.Is(normalizeStoreErr(err), api.ErrNotFound) {
			return nil
		}
		return err
	}
	if !m.ExpiresAt.After(time.Now()) {
		return nil
	}
	return s.db.WithContext(ctx).Model(&SessionModel{}).
		Where("id = ?", token).
		Update("expires_at", expiresAt).Error
}

func (s *GormSessionStore) Delete(ctx context.Context, token string) error {
	return s.db.WithContext(ctx).Delete(&SessionModel{}, "id = ?", token).Error
}

func (s *GormSessionStore) DeleteByIdentity(ctx context.Context, identityID string) error {
	return s.db.WithContext(ctx).Delete(&SessionModel{}, "identity_id = ?", identityID).Error
}
