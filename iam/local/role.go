package local

import (
	"context"
	"time"

	"gorm.io/gorm"
)

// RoleAssignmentModel 是"身份 → 角色"授权行，表 iam_role_assignments，
// 复合主键 (identity_id, role_name)；角色权限码由 api.PermissionRegistry 静态定义。
type RoleAssignmentModel struct {
	IdentityID string    `gorm:"primaryKey;size:36"`
	RoleName   string    `gorm:"primaryKey;size:64"`
	CreatedAt  time.Time `gorm:"column:created_at"`
}

func (RoleAssignmentModel) TableName() string { return "iam_role_assignments" }

// GormRoleStore 是 RoleAssignmentStore 的默认实现。
type GormRoleStore struct {
	db *gorm.DB
}

func NewGormRoleStore(db *gorm.DB) *GormRoleStore { return &GormRoleStore{db: db} }

func (s *GormRoleStore) ListRoleNames(ctx context.Context, identityID string) ([]string, error) {
	var rows []RoleAssignmentModel
	if err := s.db.WithContext(ctx).Find(&rows, "identity_id = ?", identityID).Error; err != nil {
		return nil, err
	}
	out := make([]string, 0, len(rows))
	for _, r := range rows {
		out = append(out, r.RoleName)
	}
	return out, nil
}

func (s *GormRoleStore) SetRoleNames(ctx context.Context, identityID string, roleNames []string) error {
	return s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := tx.Delete(&RoleAssignmentModel{}, "identity_id = ?", identityID).Error; err != nil {
			return err
		}
		if len(roleNames) == 0 {
			return nil
		}
		rows := make([]RoleAssignmentModel, 0, len(roleNames))
		for _, name := range roleNames {
			rows = append(rows, RoleAssignmentModel{IdentityID: identityID, RoleName: name, CreatedAt: time.Now()})
		}
		return tx.Create(&rows).Error
	})
}
