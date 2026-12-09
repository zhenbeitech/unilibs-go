package local

import (
	"context"
	"errors"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// LoginThrottleStore 登录失败计数（锁定）：Engine 在 Login 前查有效计数、
// 密码比对失败后记录、成功后清零。store 未实现时节流整体关闭（类型断言探测，
// 同 SessionToucher 惯例）。三个方法的落库失败均按尽力而为处理——计数查询
// 失败放行登录（可用性优先），记录/清零失败静默忽略。
type LoginThrottleStore interface {
	// CountLoginFailures 返回截至 now 仍有效的失败计数：距上次失败超过
	// window 的过期计数视作 0；行缺失计 0。
	CountLoginFailures(ctx context.Context, identifier string, now time.Time, window time.Duration) (int64, error)
	// RecordLoginFailure 记录一次失败：窗口内累计 +1，窗口外重置为 1。
	RecordLoginFailure(ctx context.Context, identifier string, now time.Time, window time.Duration) error
	// ClearLoginFailures 登录成功后清零（幂等）。
	ClearLoginFailures(ctx context.Context, identifier string) error
}

// LoginFailureModel 默认 GORM store 的登录失败计数行，表 iam_login_failures。
// 单行 per identifier（fail_count + last_fail_at），窗口比较全部在 Go 侧完成，
// 不下推 SQL 时间运算（规避方言/驱动时区差异）。
type LoginFailureModel struct {
	Identifier string    `gorm:"primaryKey;size:255"`
	FailCount  int64     `gorm:"column:fail_count"`
	LastFailAt time.Time `gorm:"column:last_fail_at"`
}

func (LoginFailureModel) TableName() string { return "iam_login_failures" }

// CountLoginFailures 语义见 LoginThrottleStore。窗口比较在 Go 侧完成，
// 不下推 SQL 时间运算（规避方言/驱动时区差异）。
func (s *GormIdentityStore) CountLoginFailures(ctx context.Context, identifier string, now time.Time, window time.Duration) (int64, error) {
	var m LoginFailureModel
	err := s.db.WithContext(ctx).First(&m, "identifier = ?", identifier).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	if now.Sub(m.LastFailAt) >= window {
		return 0, nil
	}
	return m.FailCount, nil
}

// RecordLoginFailure 语义见 LoginThrottleStore。读-改-写后按 identifier
// upsert：并发同标识竞态丢一次计数可接受（节流本就尽力而为）。
func (s *GormIdentityStore) RecordLoginFailure(ctx context.Context, identifier string, now time.Time, window time.Duration) error {
	var m LoginFailureModel
	err := s.db.WithContext(ctx).First(&m, "identifier = ?", identifier).Error
	switch {
	case errors.Is(err, gorm.ErrRecordNotFound):
		m = LoginFailureModel{Identifier: identifier, FailCount: 1, LastFailAt: now}
	case err != nil:
		return err
	default:
		if now.Sub(m.LastFailAt) >= window {
			m.FailCount = 0
		}
		m.FailCount++
		m.LastFailAt = now
	}
	return s.db.WithContext(ctx).Clauses(clause.OnConflict{
		Columns:   []clause.Column{{Name: "identifier"}},
		DoUpdates: clause.AssignmentColumns([]string{"fail_count", "last_fail_at"}),
	}).Create(&m).Error
}

// ClearLoginFailures 语义见 LoginThrottleStore。
func (s *GormIdentityStore) ClearLoginFailures(ctx context.Context, identifier string) error {
	return s.db.WithContext(ctx).Where("identifier = ?", identifier).Delete(&LoginFailureModel{}).Error
}
