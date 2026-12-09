package local

import (
	"context"
	"time"

	"gorm.io/gorm"

	api "code.zhenbei.tech/unilibs/iam/api"
)

// ---- 审计与 PII 揭示的默认 GORM 落库面（2026-10 审计批次；DESIGN 对齐
// Kotlin unilibs-iam 的 iam_audit_logs / iam_pii_reveal_logs 表形）----

// AuditLogModel 是审计行，表 iam_audit_logs（append-only，只存事件字段不二
// 次加工）。主键 id 是数据库自增 bigint（写入按到达序单调，读面按写入序回放
// ——对齐 Kotlin 表形的 bigint 雪花主键），uuid 是对外寻址键（本波无读面，
// 预留）。tenant 投影 uuid/code 双可空列（TenantRef 的落库形态）。
type AuditLogModel struct {
	ID           uint64    `gorm:"primaryKey;autoIncrement"`
	UUID         string    `gorm:"column:uuid;size:36;uniqueIndex"`
	PrincipalRef string    `gorm:"column:principal_ref;size:128"`
	TenantUUID   string    `gorm:"column:tenant_uuid;size:64;default:''"`
	TenantCode   string    `gorm:"column:tenant_code;size:64;default:''"`
	Action       string    `gorm:"size:128"`
	TargetRef    string    `gorm:"column:target_ref;size:128;default:''"`
	OccurredAt   time.Time `gorm:"column:occurred_at"`
	Detail       string    `gorm:"size:1024;default:''"`
	CreatedAt    time.Time `gorm:"column:created_at"`
}

func (AuditLogModel) TableName() string { return "iam_audit_logs" }

// GormAuditSink 是 api.AuditSink 的默认实现（本地落库面，iam_audit_logs
// append-only），字段原样落库不做加工：
//   - 合法事件必须落库且不得改写字段（尤其 OccurredAt——事件自带时刻，
//     非入库时钟）；本实现零校验丢事件、零字段改写，持久层异常如实上抛
//     （审计不可静默丢痕）；
//   - PrincipalRef 开放字符串直存（机器会话 sub=clientId 无 SubjectRef）；
//     tenant 投影 uuid/code 双列（code-anchored 降级引用的保真形态）。
type GormAuditSink struct{ db *gorm.DB }

func NewGormAuditSink(db *gorm.DB) *GormAuditSink { return &GormAuditSink{db: db} }

// Record 落一条审计事件（契约见 api.AuditSink）。必填缺失（Kotlin 侧为非空
// 类型 principalRef/action/occurredAt，Go 以运行时校验补位）→ 400 拒绝——
// 这是对非法事件的拒绝，不构成「丢事件」。
func (s *GormAuditSink) Record(ctx context.Context, event *api.AuditEvent) error {
	if event == nil {
		return api.NewError(400, "iam: AuditEvent 必填")
	}
	if event.PrincipalRef == "" || event.Action == "" || event.OccurredAt.IsZero() {
		return api.NewError(400, "iam: AuditEvent 缺必填字段（principal_ref/action/occurred_at）")
	}
	m := AuditLogModel{
		UUID:         api.NewUUID(),
		PrincipalRef: event.PrincipalRef,
		Action:       event.Action,
		TargetRef:    event.TargetRef,
		OccurredAt:   event.OccurredAt,
		Detail:       event.Detail,
		CreatedAt:    time.Now().UTC(),
	}
	if event.Tenant != nil {
		m.TenantUUID = event.Tenant.ID
		m.TenantCode = event.Tenant.Code
	}
	return normalizeStoreErr(s.db.WithContext(ctx).Create(&m).Error)
}

// ListAll 全量回放（写入序 = id 升序；对齐 Kotlin IamAuditLogRepository
// .listAll 端口）：审计留痕量级由宿主轮转/归档策略管理，读面不做分页。
func (s *GormAuditSink) ListAll(ctx context.Context) ([]AuditLogModel, error) {
	var rows []AuditLogModel
	if err := s.db.WithContext(ctx).Order("id").Find(&rows).Error; err != nil {
		return nil, err
	}
	return rows, nil
}

// PiiRevealLogModel 是 PII 揭示留痕行，表 iam_pii_reveal_logs（append-only，
// 不记被查看的原文值——只记谁/何时/看了谁的什么/经哪个端点）。主键 id 自增
// bigint（到达序），uuid 是对外寻址键（预留）。
type PiiRevealLogModel struct {
	ID          uint64    `gorm:"primaryKey;autoIncrement"`
	UUID        string    `gorm:"column:uuid;size:36;uniqueIndex"`
	TenantCode  string    `gorm:"column:tenant_code;size:64;default:''"`
	IdentityID  string    `gorm:"column:identity_id;size:64;default:''"`
	SubjectType string    `gorm:"column:subject_type;size:32"`
	SubjectUUID string    `gorm:"column:subject_uuid;size:64;default:''"`
	Field       string    `gorm:"size:64"`
	HTTPMethod  string    `gorm:"column:http_method;size:8"`
	Path        string    `gorm:"size:512"`
	Status      int       `gorm:"size:int"`
	CreatedAt   time.Time `gorm:"column:created_at"`
}

func (PiiRevealLogModel) TableName() string { return "iam_pii_reveal_logs" }

// GormPiiRevealLogStore 是 api.PiiRevealLogStore 的默认实现。
type GormPiiRevealLogStore struct{ db *gorm.DB }

func NewGormPiiRevealLogStore(db *gorm.DB) *GormPiiRevealLogStore {
	return &GormPiiRevealLogStore{db: db}
}

// Append 追加一条留痕行（uuid 服务端生成；CreatedAt 落库时钟）。
func (s *GormPiiRevealLogStore) Append(ctx context.Context, row *api.PiiRevealLog) error {
	m := PiiRevealLogModel{
		UUID:        api.NewUUID(),
		TenantCode:  row.TenantCode,
		IdentityID:  row.IdentityID,
		SubjectType: row.SubjectType,
		SubjectUUID: row.SubjectUUID,
		Field:       row.Field,
		HTTPMethod:  row.HTTPMethod,
		Path:        row.Path,
		Status:      row.Status,
		CreatedAt:   time.Now().UTC(),
	}
	if err := s.db.WithContext(ctx).Create(&m).Error; err != nil {
		return normalizeStoreErr(err)
	}
	row.CreatedAt = m.CreatedAt
	return nil
}

// ListAll 全量回放（写入序 = id 升序），供宿主检索与测试断言。
func (s *GormPiiRevealLogStore) ListAll(ctx context.Context) ([]PiiRevealLogModel, error) {
	var rows []PiiRevealLogModel
	if err := s.db.WithContext(ctx).Order("id").Find(&rows).Error; err != nil {
		return nil, err
	}
	return rows, nil
}
