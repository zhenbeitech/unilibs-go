package local

import (
	"context"
	"database/sql/driver"
	"errors"
	"time"

	"gorm.io/gorm"

	api "code.zhenbei.tech/unilibs/iam/api"
)

// EIAM 扩展域的默认 GORM 实现（DESIGN-EIAM §2.4/§3；批次一：租户/成员/挑战态
// 中间凭证）。建表 SQL 见 migrations/{pg,mysql}/0004_eiam.up.sql；SQLite（测试）
// 经 AutoMigrate 用同名列建表。其余扩展表（标识/组织/角色范围/机器/Agent）的
// GORM 模型随各自实现批次补入，列定义以 0003 SQL 为准。

// TenantModel 是租户注册表行，表 iam_tenants（code 即主键/join key）。
type TenantModel struct {
	Code      string    `gorm:"primaryKey;size:64"`
	Name      string    `gorm:"size:255"`
	Status    string    `gorm:"size:16;default:enabled"`
	CreatedAt time.Time `gorm:"column:created_at"`
	UpdatedAt time.Time `gorm:"column:updated_at"`
}

func (TenantModel) TableName() string { return "iam_tenants" }

// MemberModel 是成员关系行，表 iam_members；(identity_id, tenant_code) 唯一。
type MemberModel struct {
	ID         string    `gorm:"primaryKey;size:36"`
	IdentityID string    `gorm:"size:36;uniqueIndex:uq_iam_members_identity_tenant"`
	TenantCode string    `gorm:"size:64;uniqueIndex:uq_iam_members_identity_tenant"`
	MemberType string    `gorm:"size:16;default:standard"`
	Status     string    `gorm:"size:16;default:active"`
	IsPrimary  bool      `gorm:"column:is_primary"`
	CreatedAt  time.Time `gorm:"column:created_at"`
	UpdatedAt  time.Time `gorm:"column:updated_at"`
}

func (MemberModel) TableName() string { return "iam_members" }

// PendingTokenModel 是挑战态一次性中间凭证行，表 iam_pending_tokens。
// payload 是不透明字节袋（调用方自定义 JSON），过期判定在 Go 侧按绝对时刻
// 比较（不下方言 SQL 时间运算，TouchSession 同款约定）。
type PendingTokenModel struct {
	Token     string    `gorm:"primaryKey;size:64"`
	Kind      string    `gorm:"size:32"`
	Payload   jsonBlob  `gorm:"serializer:json"`
	ExpiresAt time.Time `gorm:"column:expires_at;index"`
	CreatedAt time.Time `gorm:"column:created_at"`
}

func (PendingTokenModel) TableName() string { return "iam_pending_tokens" }

// jsonBlob 是透传 JSON 列：非空字节袋原样写入（调用方保证是合法 JSON），
// 读回原样字节；nil 落 NULL。pg JSONB / mysql JSON / sqlite TEXT 三方言同构。
type jsonBlob []byte

func (b jsonBlob) Value() (driver.Value, error) {
	if len(b) == 0 {
		return nil, nil
	}
	return string(b), nil
}

// Scan implements sql.Scanner.
func (b *jsonBlob) Scan(v any) error {
	switch t := v.(type) {
	case nil:
		*b = nil
	case []byte:
		*b = append([]byte(nil), t...)
	case string:
		*b = []byte(t)
	default:
		return api.NewError(500, "iam: pending payload 列类型不支持")
	}
	return nil
}

// MarshalJSON implements json.Marshaler（serializer:json 路径走 []byte 的
// base64 编码，这里改写为原文透传，payload 恒为合法 JSON 文本）。
func (b jsonBlob) MarshalJSON() ([]byte, error) {
	if len(b) == 0 {
		return []byte("null"), nil
	}
	return b, nil
}

// UnmarshalJSON implements json.Unmarshaler.
func (b *jsonBlob) UnmarshalJSON(data []byte) error {
	if string(data) == "null" {
		*b = nil
		return nil
	}
	*b = append([]byte(nil), data...)
	return nil
}

// IdentityTierStore 是 IdentityStore 的可选扩展（类型断言探测，同
// LoginThrottleStore 惯例）：读写身份行的 EIAM 分层列 backend_tier
// （DESIGN-EIAM §3.1；空 = 不分层，多租户门对空分层账号不生效）。
// 宿主自备身份存储未实现本接口时，分层信息不可读 → 一律按空分层处理
// （内核语义），不报错。
type IdentityTierStore interface {
	// BackendTier 返回身份行的分层码；缺行 → ErrNotFound。
	BackendTier(ctx context.Context, identityID string) (string, error)
	// SetBackendTier 写分层码（tier 语法由调用方约定；空串 = 清除分层）。
	SetBackendTier(ctx context.Context, identityID, tier string) error
}

// BackendTier 读身份行的 backend_tier 列（IdentityTierStore）。
func (s *GormIdentityStore) BackendTier(ctx context.Context, identityID string) (string, error) {
	var tier string
	err := s.db.WithContext(ctx).Model(&IdentityModel{}).
		Where("id = ?", identityID).Select("backend_tier").Scan(&tier).Error
	if err != nil {
		return "", normalizeStoreErr(err)
	}
	return tier, nil
}

// SetBackendTier 写身份行的 backend_tier 列（IdentityTierStore）。
func (s *GormIdentityStore) SetBackendTier(ctx context.Context, identityID, tier string) error {
	res := s.db.WithContext(ctx).Model(&IdentityModel{}).
		Where("id = ?", identityID).Update("backend_tier", tier)
	if res.Error != nil {
		return normalizeStoreErr(res.Error)
	}
	if res.RowsAffected == 0 {
		return api.ErrNotFound
	}
	return nil
}

// GormTenantStore 是 api.TenantStore 的默认实现。
type GormTenantStore struct{ db *gorm.DB }

func NewGormTenantStore(db *gorm.DB) *GormTenantStore { return &GormTenantStore{db: db} }

func tenantToModel(t *api.Tenant) TenantModel {
	return TenantModel{Code: t.Code, Name: t.Name, Status: t.Status,
		CreatedAt: t.CreatedAt, UpdatedAt: t.UpdatedAt}
}

func (s *GormTenantStore) Create(ctx context.Context, t *api.Tenant) error {
	if t.Status == "" {
		t.Status = api.TenantStatusEnabled
	}
	now := time.Now().UTC()
	if t.CreatedAt.IsZero() {
		t.CreatedAt = now
	}
	if t.UpdatedAt.IsZero() {
		t.UpdatedAt = now
	}
	m := tenantToModel(t)
	if err := s.db.WithContext(ctx).Create(&m).Error; err != nil {
		return normalizeStoreErr(err)
	}
	return nil
}

func (s *GormTenantStore) GetByCode(ctx context.Context, code string) (*api.Tenant, error) {
	var m TenantModel
	if err := s.db.WithContext(ctx).First(&m, "code = ?", code).Error; err != nil {
		return nil, normalizeStoreErr(err)
	}
	return &api.Tenant{Code: m.Code, Name: m.Name, Status: m.Status,
		CreatedAt: m.CreatedAt, UpdatedAt: m.UpdatedAt}, nil
}

func (s *GormTenantStore) List(ctx context.Context) ([]*api.Tenant, error) {
	var ms []TenantModel
	if err := s.db.WithContext(ctx).Order("code").Find(&ms).Error; err != nil {
		return nil, err
	}
	out := make([]*api.Tenant, 0, len(ms))
	for i := range ms {
		out = append(out, &api.Tenant{Code: ms[i].Code, Name: ms[i].Name, Status: ms[i].Status,
			CreatedAt: ms[i].CreatedAt, UpdatedAt: ms[i].UpdatedAt})
	}
	return out, nil
}

func (s *GormTenantStore) SetStatus(ctx context.Context, code, status string) error {
	res := s.db.WithContext(ctx).Model(&TenantModel{}).
		Where("code = ?", code).Update("status", status)
	if res.Error != nil {
		return normalizeStoreErr(res.Error)
	}
	if res.RowsAffected == 0 {
		return api.ErrNotFound
	}
	return nil
}

// GormMemberStore 是 api.MemberStore 的默认实现。
type GormMemberStore struct{ db *gorm.DB }

func NewGormMemberStore(db *gorm.DB) *GormMemberStore { return &GormMemberStore{db: db} }

// memberToModel 行主键取随机 UUID（列宽 36，0003 SQL）；行的业务寻址键是
// (identity_id, tenant_code) 唯一索引，主键只需不撞车。
func memberToModel(m *api.Member) MemberModel {
	return MemberModel{ID: api.NewUUID(), IdentityID: m.IdentityID,
		TenantCode: m.TenantCode, MemberType: m.MemberType, Status: m.Status,
		IsPrimary: m.IsPrimary, CreatedAt: m.CreatedAt, UpdatedAt: m.UpdatedAt}
}

func memberFromModel(m *MemberModel) *api.Member {
	return &api.Member{IdentityID: m.IdentityID, TenantCode: m.TenantCode,
		MemberType: m.MemberType, Status: m.Status, IsPrimary: m.IsPrimary,
		CreatedAt: m.CreatedAt, UpdatedAt: m.UpdatedAt}
}

// Upsert 幂等挂成员关系：可移植 upsert（查→插，撞唯一键归一 ErrConflict 后收敛
// 到更新，DESIGN-EIAM §3.3；不用 mysql ON DUPLICATE KEY / pg RETURNING）。
// 已存在（含并发收敛路径）时仅更新 member_type/is_primary，既有 status 不被
// 覆写——停用/启用语义归 SetMemberStatus，重跑入职建档不得暗中复活停用成员。
func (s *GormMemberStore) Upsert(ctx context.Context, m *api.Member) error {
	if m.MemberType == "" {
		m.MemberType = api.MemberTypeStandard
	}
	if m.Status == "" {
		m.Status = api.MemberStatusActive
	}
	now := time.Now().UTC()
	if m.CreatedAt.IsZero() {
		m.CreatedAt = now
	}
	m.UpdatedAt = now
	existing, err := s.Get(ctx, m.IdentityID, m.TenantCode)
	switch {
	case err == nil:
		m.CreatedAt = existing.CreatedAt
		return s.updateMutable(ctx, m)
	case !errors.Is(err, api.ErrNotFound):
		return err
	}
	mm := memberToModel(m)
	if err := s.db.WithContext(ctx).Create(&mm).Error; err != nil {
		if !errors.Is(normalizeStoreErr(err), api.ErrConflict) {
			return normalizeStoreErr(err)
		}
		// 并发撞唯一键：重取一次收敛到更新路径。
		existing, err = s.Get(ctx, m.IdentityID, m.TenantCode)
		if err != nil {
			return err
		}
		m.CreatedAt = existing.CreatedAt
		return s.updateMutable(ctx, m)
	}
	return nil
}

func (s *GormMemberStore) updateMutable(ctx context.Context, m *api.Member) error {
	res := s.db.WithContext(ctx).Model(&MemberModel{}).
		Where("identity_id = ? AND tenant_code = ?", m.IdentityID, m.TenantCode).
		Updates(map[string]any{"member_type": m.MemberType, "is_primary": m.IsPrimary,
			"updated_at": m.UpdatedAt})
	if res.Error != nil {
		return normalizeStoreErr(res.Error)
	}
	if res.RowsAffected == 0 {
		return api.ErrNotFound
	}
	return nil
}

func (s *GormMemberStore) Get(ctx context.Context, identityID, tenantCode string) (*api.Member, error) {
	var m MemberModel
	if err := s.db.WithContext(ctx).
		First(&m, "identity_id = ? AND tenant_code = ?", identityID, tenantCode).Error; err != nil {
		return nil, normalizeStoreErr(err)
	}
	return memberFromModel(&m), nil
}

func (s *GormMemberStore) SetStatus(ctx context.Context, identityID, tenantCode, status string) error {
	res := s.db.WithContext(ctx).Model(&MemberModel{}).
		Where("identity_id = ? AND tenant_code = ?", identityID, tenantCode).
		Updates(map[string]any{"status": status, "updated_at": time.Now().UTC()})
	if res.Error != nil {
		return normalizeStoreErr(res.Error)
	}
	if res.RowsAffected == 0 {
		return api.ErrNotFound
	}
	return nil
}

func (s *GormMemberStore) ListByTenant(ctx context.Context, tenantCode string, offset, limit int) ([]*api.Member, int64, error) {
	var total int64
	if err := s.db.WithContext(ctx).Model(&MemberModel{}).
		Where("tenant_code = ?", tenantCode).Count(&total).Error; err != nil {
		return nil, 0, err
	}
	var ms []MemberModel
	if err := s.db.WithContext(ctx).Where("tenant_code = ?", tenantCode).
		Order("created_at").Order("id").Offset(offset).Limit(limit).Find(&ms).Error; err != nil {
		return nil, 0, err
	}
	out := make([]*api.Member, 0, len(ms))
	for i := range ms {
		out = append(out, memberFromModel(&ms[i]))
	}
	return out, total, nil
}

func (s *GormMemberStore) ListByIdentity(ctx context.Context, identityID string) ([]*api.Member, error) {
	var ms []MemberModel
	if err := s.db.WithContext(ctx).Where("identity_id = ?", identityID).
		Order("created_at").Find(&ms).Error; err != nil {
		return nil, err
	}
	out := make([]*api.Member, 0, len(ms))
	for i := range ms {
		out = append(out, memberFromModel(&ms[i]))
	}
	return out, nil
}

// ListActiveTenantRefs：活跃成员关系（status=active）× 启用租户（status=enabled）
// 的候选集，按 is_primary 优先、成员关系建立序次之。TenantRef.ID 取租户 code
// （local 租户以 code 为主键；服务端 wire 的 uuid id 是其平台内码，kit 不越界仿造）。
func (s *GormMemberStore) ListActiveTenantRefs(ctx context.Context, identityID string) ([]api.TenantRef, error) {
	var rows []struct {
		Code      string
		Name      string
		IsPrimary bool
	}
	err := s.db.WithContext(ctx).Table("iam_members").
		Select("iam_tenants.code AS code, iam_tenants.name AS name, iam_members.is_primary AS is_primary").
		Joins("JOIN iam_tenants ON iam_tenants.code = iam_members.tenant_code").
		Where("iam_members.identity_id = ? AND iam_members.status = ? AND iam_tenants.status = ?",
			identityID, api.MemberStatusActive, api.TenantStatusEnabled).
		Order("is_primary DESC").Order("iam_members.created_at").Scan(&rows).Error
	if err != nil {
		return nil, err
	}
	out := make([]api.TenantRef, 0, len(rows))
	for _, r := range rows {
		out = append(out, api.TenantRef{ID: r.Code, Code: r.Code, Name: r.Name})
	}
	return out, nil
}

// GormPendingTokenStore 是 api.PendingTokenStore 的默认实现。
type GormPendingTokenStore struct{ db *gorm.DB }

func NewGormPendingTokenStore(db *gorm.DB) *GormPendingTokenStore {
	return &GormPendingTokenStore{db: db}
}

// Issue 签发一次性中间凭证：随机 UUID 即 token（不可猜测），过期时刻 = now+ttl
// （绝对时刻，读侧在 Go 侧比较）。
func (s *GormPendingTokenStore) Issue(ctx context.Context, kind string, payload []byte, ttl time.Duration) (string, error) {
	token := api.NewUUID()
	m := PendingTokenModel{Token: token, Kind: kind, Payload: payload,
		ExpiresAt: time.Now().UTC().Add(ttl), CreatedAt: time.Now().UTC()}
	if err := s.db.WithContext(ctx).Create(&m).Error; err != nil {
		return "", normalizeStoreErr(err)
	}
	return token, nil
}

// Consume 原子取出并删除（消费即焚，验证对错都删）：先读行拿 payload，再按
// token 条件删除——并发消费只有一个调用方删中（RowsAffected==1），其余按
// ErrNotFound 收敛；已过期行顺带清理后同样 ErrNotFound。
func (s *GormPendingTokenStore) Consume(ctx context.Context, token string) (string, []byte, error) {
	var m PendingTokenModel
	if err := s.db.WithContext(ctx).First(&m, "token = ?", token).Error; err != nil {
		return "", nil, normalizeStoreErr(err)
	}
	res := s.db.WithContext(ctx).Where("token = ?", token).Delete(&PendingTokenModel{})
	if res.Error != nil {
		return "", nil, res.Error
	}
	if res.RowsAffected == 0 {
		// 并发竞争败者：令牌已被其他消费者取走。
		return "", nil, api.ErrNotFound
	}
	if !m.ExpiresAt.After(time.Now()) {
		return "", nil, api.ErrNotFound
	}
	return m.Kind, m.Payload, nil
}

// ---- 批次二：组织架构 / 角色数据范围（DESIGN-EIAM §2.3/§2.6/§3.2）----

// OrgModel 是组织节点行，表 iam_orgs（单表邻接树，恒属单一租户；列定义与
// 0003 SQL 一致）。
type OrgModel struct {
	ID         string    `gorm:"primaryKey;size:36"`
	TenantCode string    `gorm:"size:64;index"`
	ParentID   string    `gorm:"column:parent_id;size:36;index;default:''"`
	Name       string    `gorm:"size:255"`
	Code       string    `gorm:"size:64;default:''"`
	SortOrder  int       `gorm:"column:sort_order"`
	Status     string    `gorm:"size:16;default:active"`
	CreatedAt  time.Time `gorm:"column:created_at"`
	UpdatedAt  time.Time `gorm:"column:updated_at"`
}

func (OrgModel) TableName() string { return "iam_orgs" }

// OrgMemberModel 是组织挂载行，表 iam_org_members，复合主键 (org_id, identity_id)。
type OrgMemberModel struct {
	OrgID      string    `gorm:"primaryKey;size:36"`
	IdentityID string    `gorm:"primaryKey;size:36;index"`
	Active     bool      `gorm:"default:true"`
	CreatedAt  time.Time `gorm:"column:created_at"`
}

func (OrgMemberModel) TableName() string { return "iam_org_members" }

// RoleScopeModel 是"角色 → 数据范围"行，表 iam_role_scopes（role_name 主键；
// scope_value 存 custom 时的 org id 数组，JSON 列）。
type RoleScopeModel struct {
	RoleName  string    `gorm:"primaryKey;size:64;column:role_name"`
	DataScope string    `gorm:"column:data_scope;size:16;default:all"`
	OrgIDs    []string  `gorm:"serializer:json;column:scope_value"`
	UpdatedAt time.Time `gorm:"column:updated_at"`
}

func (RoleScopeModel) TableName() string { return "iam_role_scopes" }

// GormOrgStore 是 api.OrgStore 的默认实现。
type GormOrgStore struct{ db *gorm.DB }

func NewGormOrgStore(db *gorm.DB) *GormOrgStore { return &GormOrgStore{db: db} }

func orgToModel(o *api.Org) OrgModel {
	return OrgModel{ID: o.ID, TenantCode: o.TenantCode, ParentID: o.ParentID,
		Name: o.Name, Code: o.Code, SortOrder: o.SortOrder, Status: o.Status,
		CreatedAt: o.CreatedAt, UpdatedAt: o.UpdatedAt}
}

func orgFromModel(m *OrgModel) *api.Org {
	return &api.Org{ID: m.ID, TenantCode: m.TenantCode, ParentID: m.ParentID,
		Name: m.Name, Code: m.Code, SortOrder: m.SortOrder, Status: m.Status,
		CreatedAt: m.CreatedAt, UpdatedAt: m.UpdatedAt}
}

// orgUpdateFields 是 api.OrgStore.Update 的字段白名单（DESIGN-EIAM §2.6 的
// 服务面白名单 name/code/sort_order/status + parent_id：仅经 MoveOrg 的环检测/
// 同租户/同名守卫后写入，服务层 UpdateOrg 不透传该键）。
var orgUpdateFields = map[string]bool{
	"name": true, "code": true, "sort_order": true, "status": true, "parent_id": true,
}

// CheckOrgUpdateFields 校验 OrgStore.Update 的字段白名单，供自备存储的宿主复用。
func CheckOrgUpdateFields(fields map[string]any) error {
	for k := range fields {
		if !orgUpdateFields[k] {
			return api.NewError(400, "iam: 不支持的 org 更新字段 "+k)
		}
	}
	return nil
}

func (s *GormOrgStore) Create(ctx context.Context, o *api.Org) error {
	if o.Status == "" {
		o.Status = api.OrgStatusActive
	}
	now := time.Now().UTC()
	if o.CreatedAt.IsZero() {
		o.CreatedAt = now
	}
	if o.UpdatedAt.IsZero() {
		o.UpdatedAt = now
	}
	m := orgToModel(o)
	if err := s.db.WithContext(ctx).Create(&m).Error; err != nil {
		return normalizeStoreErr(err)
	}
	return nil
}

func (s *GormOrgStore) Get(ctx context.Context, orgID string) (*api.Org, error) {
	var m OrgModel
	if err := s.db.WithContext(ctx).First(&m, "id = ?", orgID).Error; err != nil {
		return nil, normalizeStoreErr(err)
	}
	return orgFromModel(&m), nil
}

func (s *GormOrgStore) Update(ctx context.Context, orgID string, fields map[string]any) error {
	if err := CheckOrgUpdateFields(fields); err != nil {
		return err
	}
	if len(fields) == 0 {
		return nil
	}
	fields["updated_at"] = time.Now().UTC()
	res := s.db.WithContext(ctx).Model(&OrgModel{}).Where("id = ?", orgID).Updates(fields)
	if res.Error != nil {
		return normalizeStoreErr(res.Error)
	}
	if res.RowsAffected == 0 {
		return api.ErrNotFound
	}
	return nil
}

func (s *GormOrgStore) Delete(ctx context.Context, orgID string) error {
	return normalizeStoreErr(s.db.WithContext(ctx).Delete(&OrgModel{}, "id = ?", orgID).Error)
}

func (s *GormOrgStore) ListByTenant(ctx context.Context, tenantCode string) ([]*api.Org, error) {
	var ms []OrgModel
	if err := s.db.WithContext(ctx).Where("tenant_code = ?", tenantCode).
		Order("sort_order").Order("created_at").Find(&ms).Error; err != nil {
		return nil, err
	}
	out := make([]*api.Org, 0, len(ms))
	for i := range ms {
		out = append(out, orgFromModel(&ms[i]))
	}
	return out, nil
}

// GormOrgMemberStore 是 api.OrgMemberStore 的默认实现。Replace 的租户归属
// 校验直查 iam_members（默认 GORM 同库约定；跨库自备存储的宿主自行实现本接口）。
type GormOrgMemberStore struct{ db *gorm.DB }

func NewGormOrgMemberStore(db *gorm.DB) *GormOrgMemberStore { return &GormOrgMemberStore{db: db} }

// Replace 整体替换节点成员：identityIDs 逐个校验在同租户持活跃成员关系
// （跨租户/非成员 → ErrBadRequest），随后删旧插新（事务内）。
func (s *GormOrgMemberStore) Replace(ctx context.Context, orgID string, identityIDs []string, tenantCode string) error {
	seen := map[string]bool{}
	ids := make([]string, 0, len(identityIDs))
	for _, id := range identityIDs {
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		ids = append(ids, id)
	}
	for _, id := range ids {
		var n int64
		if err := s.db.WithContext(ctx).Model(&MemberModel{}).
			Where("identity_id = ? AND tenant_code = ? AND status = ?", id, tenantCode, api.MemberStatusActive).
			Count(&n).Error; err != nil {
			return err
		}
		if n == 0 {
			return api.NewError(400, "iam: 身份不属于目标租户（或成员关系非活跃）")
		}
	}
	return s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := tx.Delete(&OrgMemberModel{}, "org_id = ?", orgID).Error; err != nil {
			return err
		}
		if len(ids) == 0 {
			return nil
		}
		now := time.Now().UTC()
		rows := make([]OrgMemberModel, 0, len(ids))
		for _, id := range ids {
			rows = append(rows, OrgMemberModel{OrgID: orgID, IdentityID: id, Active: true, CreatedAt: now})
		}
		return tx.Create(&rows).Error
	})
}

func (s *GormOrgMemberStore) ListMembers(ctx context.Context, orgID string) ([]api.OrgMember, error) {
	var ms []OrgMemberModel
	if err := s.db.WithContext(ctx).Where("org_id = ?", orgID).Order("created_at").Find(&ms).Error; err != nil {
		return nil, err
	}
	out := make([]api.OrgMember, 0, len(ms))
	for _, m := range ms {
		out = append(out, api.OrgMember{OrgID: m.OrgID, IdentityID: m.IdentityID,
			Active: m.Active, CreatedAt: m.CreatedAt})
	}
	return out, nil
}

func (s *GormOrgMemberStore) ListOrgsOfIdentity(ctx context.Context, tenantCode, identityID string) ([]string, error) {
	var rows []struct{ OrgID string }
	err := s.db.WithContext(ctx).Table("iam_org_members").
		Select("iam_org_members.org_id AS org_id").
		Joins("JOIN iam_orgs ON iam_orgs.id = iam_org_members.org_id").
		Where("iam_org_members.identity_id = ? AND iam_orgs.tenant_code = ? AND iam_org_members.active = ?",
			identityID, tenantCode, true).
		Order("iam_org_members.created_at").Scan(&rows).Error
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(rows))
	for _, r := range rows {
		out = append(out, r.OrgID)
	}
	return out, nil
}

// GormRoleScopeStore 是 api.RoleScopeStore 的默认实现。
type GormRoleScopeStore struct{ db *gorm.DB }

func NewGormRoleScopeStore(db *gorm.DB) *GormRoleScopeStore { return &GormRoleScopeStore{db: db} }

// Set 写角色数据范围；scope 为 nil 时删除该行（回到缺省 all）。幂等。
func (s *GormRoleScopeStore) Set(ctx context.Context, roleName string, scope *api.RoleScope) error {
	if scope == nil {
		return normalizeStoreErr(s.db.WithContext(ctx).
			Delete(&RoleScopeModel{}, "role_name = ?", roleName).Error)
	}
	m := RoleScopeModel{RoleName: roleName, DataScope: scope.Scope, OrgIDs: scope.OrgIDs,
		UpdatedAt: time.Now().UTC()}
	// 可移植 upsert（查→插，冲突归一后收敛到更新；§3.3 同款纪律）。
	var existing RoleScopeModel
	err := s.db.WithContext(ctx).First(&existing, "role_name = ?", roleName).Error
	switch {
	case err == nil:
		return s.db.WithContext(ctx).Model(&RoleScopeModel{}).
			Where("role_name = ?", roleName).
			Updates(map[string]any{"data_scope": m.DataScope, "scope_value": m.OrgIDs,
				"updated_at": m.UpdatedAt}).Error
	case errors.Is(normalizeStoreErr(err), api.ErrNotFound):
		if err := s.db.WithContext(ctx).Create(&m).Error; err != nil {
			if !errors.Is(normalizeStoreErr(err), api.ErrConflict) {
				return normalizeStoreErr(err)
			}
			// 并发撞唯一键：收敛到更新路径。
			return s.db.WithContext(ctx).Model(&RoleScopeModel{}).
				Where("role_name = ?", roleName).
				Updates(map[string]any{"data_scope": m.DataScope, "scope_value": m.OrgIDs,
					"updated_at": m.UpdatedAt}).Error
		}
		return nil
	default:
		return normalizeStoreErr(err)
	}
}

func (s *GormRoleScopeStore) Get(ctx context.Context, roleName string) (*api.RoleScope, error) {
	var m RoleScopeModel
	if err := s.db.WithContext(ctx).First(&m, "role_name = ?", roleName).Error; err != nil {
		return nil, normalizeStoreErr(err)
	}
	return &api.RoleScope{Scope: m.DataScope, OrgIDs: m.OrgIDs}, nil
}

// Effective 聚合取最宽：空角色集 → all；任一角色无配置 → all（缺省兜底）。
func (s *GormRoleScopeStore) Effective(ctx context.Context, roleNames []string) (*api.RoleScope, error) {
	if len(roleNames) == 0 {
		return &api.RoleScope{Scope: api.DataScopeAll}, nil
	}
	scopes := make([]*api.RoleScope, 0, len(roleNames))
	for _, name := range roleNames {
		sc, err := s.Get(ctx, name)
		if errors.Is(err, api.ErrNotFound) {
			return &api.RoleScope{Scope: api.DataScopeAll}, nil
		}
		if err != nil {
			return nil, err
		}
		scopes = append(scopes, sc)
	}
	return api.MostPermissive(scopes), nil
}

// ---- 批次三：多标识（DESIGN-EIAM §2.5/§4.3）----

// IdentifierModel 是扩展登录标识行，表 iam_identifiers；(type, value) 唯一，
// 与主标识列（iam_identities.identifier 唯一索引）构成两个互不知晓的键空间，
// 一致性由写入侧双向查重 + phone 单向联动保证（默认实现内置，见 GormIdentifierStore）。
// ValueIdx 是 phone 行盲索引列（0006，2026-10 凭证批次）：装配 PhoneCrypto 时
// 与 value 密文同语句落库（HMAC-SHA256 小写 hex，pepper 独立于加密主密钥）；
// 非 phone 行恒 NULL，未回填的明文 phone 行亦 NULL——(type, value_idx) 唯一
// 索引经可空列承载部分唯一语义（NULL 互不冲突，pg/mysql/sqlite 同构，对齐
// Kotlin uk_iam_identity_identifiers_phone_idx 的 WHERE 收紧）。
type IdentifierModel struct {
	ID         string    `gorm:"primaryKey;size:36"`
	IdentityID string    `gorm:"size:36;index"`
	Type       string    `gorm:"size:64;uniqueIndex:uq_iam_identifiers_type_value;uniqueIndex:uq_iam_identifiers_phone_idx,priority:1"`
	Value      string    `gorm:"size:255;uniqueIndex:uq_iam_identifiers_type_value"`
	ValueIdx   *string   `gorm:"column:value_idx;size:64;uniqueIndex:uq_iam_identifiers_phone_idx,priority:2"`
	CreatedAt  time.Time `gorm:"column:created_at"`
}

func (IdentifierModel) TableName() string { return "iam_identifiers" }

// GormIdentifierStore 是 api.IdentifierStore 的默认实现。phone 与主标识列的
// 联动直查 iam_identities（默认 GORM store 同库约定，OrgMemberStore→iam_members
// 同款先例；跨库自备存储的宿主自行实现本接口）。
type GormIdentifierStore struct {
	db *gorm.DB
	// phoneCrypto 装配时 phone 型标识值读写静态加密：等值查询（Link 双向
	// 查重/Resolve/Unlink）改走 value_idx 盲索引列，value 列对 phone 行禁 eq；
	// 其余类型维持 (type, value) 明文等值。nil = 全明文（现行为）。
	phoneCrypto *PhoneCrypto
}

func NewGormIdentifierStore(db *gorm.DB) *GormIdentifierStore { return &GormIdentifierStore{db: db} }

// SetPhoneCrypto 注入手机号静态加密套件（localiam.WithPhoneCrypto 经
// PhoneCryptoStore 能力接口调用；构造后、服役前）。
func (s *GormIdentifierStore) SetPhoneCrypto(pc *PhoneCrypto) { s.phoneCrypto = pc }

// isPhoneRow 判定该行是否走加密通道（开放类型集里只有内置 phone 常量加密；
// 对齐 Kotlin 仅 PHONE 行显式加解密、其余五类明文）。
func isPhoneRow(idType string) bool { return idType == api.IdentifierTypePhone }

// indexPhoneOrNull 计算盲索引指针：空/空白输入 → nil（无索引可算）。
func indexPhoneOrNull(pc *PhoneCrypto, value string) (*string, error) {
	idx, err := pc.Index(value)
	if err != nil {
		return nil, err
	}
	if idx == "" {
		return nil, nil
	}
	return &idx, nil
}

// findIdentifierRow 等值查一行（Link 查重 / Resolve 精确解析共用）：装配加密
// 且 phone 型走盲索引列（value 列对 phone 行禁 eq——密文随机 IV 不可等值
// 比较，明文存量行由回填器补 idx 后才可命中）；其余类型维持 (type, value)。
func (s *GormIdentifierStore) findIdentifierRow(ctx context.Context, idType, value string) (*IdentifierModel, error) {
	var row IdentifierModel
	var err error
	if s.phoneCrypto != nil && isPhoneRow(idType) {
		idx, ierr := s.phoneCrypto.Index(value)
		if ierr != nil {
			return nil, ierr
		}
		if idx == "" {
			return nil, api.ErrNotFound // 空/空白值无索引可算：视同未命中
		}
		err = s.db.WithContext(ctx).First(&row, "type = ? AND value_idx = ?", idType, idx).Error
	} else {
		err = s.db.WithContext(ctx).First(&row, "type = ? AND value = ?", idType, value).Error
	}
	if err != nil {
		return nil, normalizeStoreErr(err)
	}
	return &row, nil
}

// primaryIdentifierOf 读身份行主标识列；身份缺 → ErrNotFound。
func (s *GormIdentifierStore) primaryIdentifierOf(ctx context.Context, identityID string) (string, error) {
	var cur string
	err := s.db.WithContext(ctx).Model(&IdentityModel{}).
		Where("id = ?", identityID).Select("identifier").Scan(&cur).Error
	if err != nil {
		return "", normalizeStoreErr(err)
	}
	// Scan 不报缺行错误，补计数确认存在性。
	var n int64
	if err := s.db.WithContext(ctx).Model(&IdentityModel{}).
		Where("id = ?", identityID).Count(&n).Error; err != nil {
		return "", err
	}
	if n == 0 {
		return "", api.ErrNotFound
	}
	return cur, nil
}

// Link 挂标识（§4.3 双向查重 + phone 联动）：
//   - 标识表 (type,value) 被他人占用 → ErrConflict；同身份幂等 nil；
//   - type=phone 且该值被他人主标识列占用 → ErrConflict（归一占用语义）；
//   - 写标识表后，type=phone 且主标识列为空时回填为 v（非空且 ≠ v 只写标识表，
//     不回填也不冲突）；其余类型不动主标识列。
//
// 装配 PhoneCrypto 时：phone 型的查重与落库走盲索引（value 列密文 + value_idx
// 同语句写入，DB 层 (type, value_idx) 唯一索引兜并发）；其余类型零改动。
func (s *GormIdentifierStore) Link(ctx context.Context, identityID string, ident api.Identifier) error {
	if identityID == "" || ident.Type == "" || ident.Value == "" {
		return api.ErrBadRequest
	}
	if _, err := s.primaryIdentifierOf(ctx, identityID); err != nil {
		return err // 身份必须存在
	}
	existing, err := s.findIdentifierRow(ctx, ident.Type, ident.Value)
	switch {
	case err == nil:
		if existing.IdentityID == identityID {
			return nil // 同身份重复挂载幂等
		}
		return api.ErrConflict
	case errors.Is(err, api.ErrNotFound):
	default:
		return err
	}
	if isPhoneRow(ident.Type) {
		var n int64
		if err := s.db.WithContext(ctx).Model(&IdentityModel{}).
			Where("identifier = ? AND id <> ?", ident.Value, identityID).Count(&n).Error; err != nil {
			return err
		}
		if n > 0 {
			return api.ErrConflict // 该值已被他人主标识列占用，归一占用语义
		}
	}
	now := time.Now().UTC()
	row := IdentifierModel{ID: api.NewUUID(), IdentityID: identityID,
		Type: ident.Type, Value: ident.Value, CreatedAt: now}
	if s.phoneCrypto != nil && isPhoneRow(ident.Type) {
		ct, cerr := s.phoneCrypto.Encrypt(ident.Value)
		if cerr != nil {
			return cerr
		}
		idx, ierr := indexPhoneOrNull(s.phoneCrypto, ident.Value)
		if ierr != nil {
			return ierr
		}
		row.Value, row.ValueIdx = ct, idx
	}
	if err := s.db.WithContext(ctx).Create(&row).Error; err != nil {
		return normalizeStoreErr(err) // 并发撞唯一键 → ErrConflict
	}
	if isPhoneRow(ident.Type) {
		cur, err := s.primaryIdentifierOf(ctx, identityID)
		if err != nil {
			return err
		}
		if cur == "" { // 主标识列空缺时回填；非空且 ≠ v 只写标识表（§4.3）
			return normalizeStoreErr(s.db.WithContext(ctx).Model(&IdentityModel{}).
				Where("id = ?", identityID).Update("identifier", ident.Value).Error)
		}
	}
	return nil
}

// Unlink 按类型+值摘除（不存在幂等 nil）；type=phone 且主标识列 == value 时
// 顺带清空主标识列（手机号换绑释放旧值；主标识列非该值时不动——避免误清
// 他人的主登录键格式）。装配加密时 phone 型按盲索引定位行（value 列禁 eq）。
func (s *GormIdentifierStore) Unlink(ctx context.Context, identityID, idType, value string) error {
	if identityID == "" || idType == "" || value == "" {
		return api.ErrBadRequest
	}
	del := s.db.WithContext(ctx).Where("identity_id = ? AND type = ?", identityID, idType)
	if s.phoneCrypto != nil && isPhoneRow(idType) {
		idx, err := s.phoneCrypto.Index(value)
		if err != nil {
			return err
		}
		if idx == "" {
			del = del.Where("value = ?", value) // 空/空白值兜底：退明文等值
		} else {
			del = del.Where("value_idx = ?", idx)
		}
	} else {
		del = del.Where("value = ?", value)
	}
	res := del.Delete(&IdentifierModel{})
	if res.Error != nil {
		return normalizeStoreErr(res.Error)
	}
	if isPhoneRow(idType) && res.RowsAffected > 0 {
		if cur, err := s.primaryIdentifierOf(ctx, identityID); err == nil && cur == value {
			return normalizeStoreErr(s.db.WithContext(ctx).Model(&IdentityModel{}).
				Where("id = ?", identityID).Update("identifier", "").Error)
		}
	}
	return nil
}

// ListByIdentity 平铺某身份的全部标识（主标识列不在其中）。装配加密时
// phone 行 value 解密回明文（无版本前缀的存量行原样透传），对外契约不变。
func (s *GormIdentifierStore) ListByIdentity(ctx context.Context, identityID string) ([]api.Identifier, error) {
	var rows []IdentifierModel
	if err := s.db.WithContext(ctx).Where("identity_id = ?", identityID).
		Order("created_at").Order("id").Find(&rows).Error; err != nil {
		return nil, err
	}
	out := make([]api.Identifier, 0, len(rows))
	for _, r := range rows {
		value := r.Value
		if s.phoneCrypto != nil && isPhoneRow(r.Type) {
			plain, err := s.phoneCrypto.Decrypt(r.Value)
			if err != nil {
				return nil, err
			}
			value = plain
		}
		out = append(out, api.Identifier{Type: r.Type, Value: value, CreatedAt: r.CreatedAt})
	}
	return out, nil
}

// Resolve 解析标识值 → identity_id。idType 非空精确匹配；为空按优先级
// phone > email > 其余按注册序（created_at）。未命中 → ErrNotFound。
// 装配加密时 phone 腿走盲索引（明文存量行回填前恒 miss，对齐 Kotlin
// 「该行 phone 登录在此之前恒 miss」的回填纪律）；其余腿零改动。
func (s *GormIdentifierStore) Resolve(ctx context.Context, idType, value string) (string, error) {
	if value == "" {
		return "", api.ErrBadRequest
	}
	if idType != "" {
		row, err := s.findIdentifierRow(ctx, idType, value)
		if err != nil {
			return "", err
		}
		return row.IdentityID, nil
	}
	// 优先级解析：phone 精确 → email 精确 → 其余按注册序。
	for _, priority := range []string{api.IdentifierTypePhone, api.IdentifierTypeEmail} {
		row, err := s.findIdentifierRow(ctx, priority, value)
		if err == nil {
			return row.IdentityID, nil
		}
		if !errors.Is(err, api.ErrNotFound) {
			return "", err
		}
	}
	var row IdentifierModel
	err := s.db.WithContext(ctx).
		Where("value = ? AND type NOT IN ?", value, []string{api.IdentifierTypePhone, api.IdentifierTypeEmail}).
		Order("created_at").Order("id").First(&row).Error
	if err != nil {
		return "", normalizeStoreErr(err)
	}
	return row.IdentityID, nil
}

// ---- 批次四：机器身份与 Agent（DESIGN-EIAM §2.7/§4.8）----

// MachineModel 是 service-account 行，表 iam_machines；client_id 唯一（外部
// 自然键），secret 只存 bcrypt 摘要（明文仅 Register/Rotate 返回一次）。
type MachineModel struct {
	ID          string         `gorm:"primaryKey;size:36"`
	ClientID    string         `gorm:"column:client_id;size:128;uniqueIndex:uq_iam_machines_client"`
	SecretHash  string         `gorm:"column:secret_hash;size:255"`
	DisplayName string         `gorm:"size:255;default:''"`
	Status      string         `gorm:"size:16;default:active"`
	Tier        string         `gorm:"size:16;default:''"`
	Attributes  map[string]any `gorm:"serializer:json"`
	CreatedAt   time.Time      `gorm:"column:created_at"`
	UpdatedAt   time.Time      `gorm:"column:updated_at"`
}

func (MachineModel) TableName() string { return "iam_machines" }

// AgentModel 是智能体身份码（AIC）登记行，表 iam_agent_identities；aic 唯一
// （外部自然键，GB/T 44AC OID 串——kit 只做格式校验，段级结构归 agent 身份登记/
// 远端身份服务端）。
type AgentModel struct {
	ID           string     `gorm:"primaryKey;size:36"`
	MachineID    string     `gorm:"column:machine_id;size:36;index:idx_iam_agent_machine"`
	AIC          string     `gorm:"column:aic;size:64;uniqueIndex:uq_iam_agent_aic"`
	AICType      string     `gorm:"column:aic_type;size:16;default:entity"`
	AICStatus    string     `gorm:"column:aic_status;size:16;default:registered"`
	OntologyAIC  string     `gorm:"column:ontology_aic;size:64;default:''"`
	AICIssuer    string     `gorm:"column:aic_issuer;size:128;default:''"`
	Source       string     `gorm:"size:16;default:manual"`
	RegisteredAt *time.Time `gorm:"column:registered_at"`
	RevokedAt    *time.Time `gorm:"column:revoked_at"`
	CreatedAt    time.Time  `gorm:"column:created_at"`
	UpdatedAt    time.Time  `gorm:"column:updated_at"`
}

func (AgentModel) TableName() string { return "iam_agent_identities" }

// GormMachineStore 是 api.MachineStore 的默认实现（查→插可移植 upsert，
// 冲突归一 ErrConflict；状态机迁移校验在 SetStatus 内执法，§4.8）。
type GormMachineStore struct{ db *gorm.DB }

func NewGormMachineStore(db *gorm.DB) *GormMachineStore { return &GormMachineStore{db: db} }

func machineToAPI(r MachineModel) *api.Machine {
	return &api.Machine{ID: r.ID, ClientID: r.ClientID, DisplayName: r.DisplayName,
		Status: r.Status, Tier: r.Tier, Attributes: r.Attributes,
		CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt}
}

func (s *GormMachineStore) Create(ctx context.Context, m *api.Machine, secretHash string) error {
	// secretHash 允许为空：远端模式复用本表作机器影子目录（凭据权威在
	// 远端服务端应用面，本地不存摘要；local 模式恒非空）。
	if m == nil || m.ID == "" || m.ClientID == "" {
		return api.ErrBadRequest
	}
	now := time.Now().UTC()
	row := MachineModel{ID: m.ID, ClientID: m.ClientID, SecretHash: secretHash,
		DisplayName: m.DisplayName, Status: m.Status, Tier: m.Tier,
		Attributes: m.Attributes, CreatedAt: now, UpdatedAt: now}
	if err := s.db.WithContext(ctx).Create(&row).Error; err != nil {
		return normalizeStoreErr(err)
	}
	m.CreatedAt, m.UpdatedAt = row.CreatedAt, row.UpdatedAt
	return nil
}

func (s *GormMachineStore) GetByClientID(ctx context.Context, clientID string) (*api.Machine, error) {
	var row MachineModel
	if err := s.db.WithContext(ctx).First(&row, "client_id = ?", clientID).Error; err != nil {
		return nil, normalizeStoreErr(err)
	}
	return machineToAPI(row), nil
}

func (s *GormMachineStore) GetSecretHash(ctx context.Context, clientID string) (string, error) {
	var row MachineModel
	if err := s.db.WithContext(ctx).First(&row, "client_id = ?", clientID).Error; err != nil {
		return "", normalizeStoreErr(err)
	}
	return row.SecretHash, nil
}

func (s *GormMachineStore) UpdateSecret(ctx context.Context, clientID, secretHash string) error {
	res := s.db.WithContext(ctx).Model(&MachineModel{}).
		Where("client_id = ?", clientID).
		Updates(map[string]any{"secret_hash": secretHash, "updated_at": time.Now().UTC()})
	if res.Error != nil {
		return normalizeStoreErr(res.Error)
	}
	if res.RowsAffected == 0 {
		return api.ErrNotFound
	}
	return nil
}

// machineTransitions 是 machine 状态机迁移表（§4.8）：active ⇄ suspended；
// active|suspended → retired（终态）。
var machineTransitions = map[string]map[string]bool{
	api.MachineStatusActive:    {api.MachineStatusSuspended: true, api.MachineStatusRetired: true},
	api.MachineStatusSuspended: {api.MachineStatusActive: true, api.MachineStatusRetired: true},
	api.MachineStatusRetired:   {},
}

func (s *GormMachineStore) SetStatus(ctx context.Context, clientID, status string) error {
	if _, ok := machineTransitions[status]; !ok {
		return api.ErrBadRequest
	}
	var row MachineModel
	if err := s.db.WithContext(ctx).First(&row, "client_id = ?", clientID).Error; err != nil {
		return normalizeStoreErr(err)
	}
	if !machineTransitions[row.Status][status] {
		return api.ErrBadRequest // 非法迁移（含终态 retired 的任何再迁移）
	}
	return normalizeStoreErr(s.db.WithContext(ctx).Model(&MachineModel{}).
		Where("client_id = ?", clientID).
		Updates(map[string]any{"status": status, "updated_at": time.Now().UTC()}).Error)
}

func (s *GormMachineStore) List(ctx context.Context) ([]*api.Machine, error) {
	var rows []MachineModel
	if err := s.db.WithContext(ctx).Order("created_at").Order("client_id").Find(&rows).Error; err != nil {
		return nil, err
	}
	out := make([]*api.Machine, 0, len(rows))
	for _, r := range rows {
		out = append(out, machineToAPI(r))
	}
	return out, nil
}

// GormAgentStore 是 api.AgentIdentityStore 的默认实现（AIC 状态机迁移校验在
// SetStatus 内执法；进入 registered 补 RegisteredAt、进入 revoked 置 RevokedAt）。
type GormAgentStore struct{ db *gorm.DB }

func NewGormAgentStore(db *gorm.DB) *GormAgentStore { return &GormAgentStore{db: db} }

func agentToAPI(r AgentModel) *api.AgentIdentity {
	return &api.AgentIdentity{ID: r.ID, MachineID: r.MachineID, AIC: r.AIC,
		AICType: r.AICType, AICStatus: r.AICStatus, OntologyAIC: r.OntologyAIC,
		AICIssuer: r.AICIssuer, Source: r.Source,
		RegisteredAt: r.RegisteredAt, RevokedAt: r.RevokedAt,
		CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt}
}

func (s *GormAgentStore) Create(ctx context.Context, a *api.AgentIdentity) error {
	if a == nil || a.ID == "" || a.AIC == "" {
		return api.ErrBadRequest
	}
	now := time.Now().UTC()
	row := AgentModel{ID: a.ID, MachineID: a.MachineID, AIC: a.AIC,
		AICType: a.AICType, AICStatus: a.AICStatus, OntologyAIC: a.OntologyAIC,
		AICIssuer: a.AICIssuer, Source: a.Source, RegisteredAt: a.RegisteredAt,
		CreatedAt: now, UpdatedAt: now}
	if err := s.db.WithContext(ctx).Create(&row).Error; err != nil {
		return normalizeStoreErr(err)
	}
	a.CreatedAt, a.UpdatedAt = row.CreatedAt, row.UpdatedAt
	return nil
}

func (s *GormAgentStore) GetByAIC(ctx context.Context, aic string) (*api.AgentIdentity, error) {
	var row AgentModel
	if err := s.db.WithContext(ctx).First(&row, "aic = ?", aic).Error; err != nil {
		return nil, normalizeStoreErr(err)
	}
	return agentToAPI(row), nil
}

// agentTransitions 是 AIC 状态机迁移表（§4.8）：pending → registered|rejected；
// registered → suspended；pending|suspended → registered（Resume）；任意非终态
// → revoked（终态）。revoked 后同名 aic 不可复用（唯一索引天然拦截）。
var agentTransitions = map[string]map[string]bool{
	api.AICStatusPending:    {api.AICStatusRegistered: true, api.AICStatusRejected: true, api.AICStatusRevoked: true},
	api.AICStatusRegistered: {api.AICStatusSuspended: true, api.AICStatusRevoked: true},
	api.AICStatusSuspended:  {api.AICStatusRegistered: true, api.AICStatusRevoked: true},
	api.AICStatusRejected:   {api.AICStatusRevoked: true},
	api.AICStatusRevoked:    {},
}

func (s *GormAgentStore) SetStatus(ctx context.Context, aic, status string) error {
	if _, ok := agentTransitions[status]; !ok {
		return api.ErrBadRequest
	}
	var row AgentModel
	if err := s.db.WithContext(ctx).First(&row, "aic = ?", aic).Error; err != nil {
		return normalizeStoreErr(err)
	}
	if !agentTransitions[row.AICStatus][status] {
		return api.ErrBadRequest // 非法迁移（含终态 revoked 的任何再迁移）
	}
	now := time.Now().UTC()
	fields := map[string]any{"aic_status": status, "updated_at": now}
	if status == api.AICStatusRegistered && row.RegisteredAt == nil {
		fields["registered_at"] = now
	}
	if status == api.AICStatusRevoked {
		fields["revoked_at"] = now
	}
	return normalizeStoreErr(s.db.WithContext(ctx).Model(&AgentModel{}).
		Where("aic = ?", aic).Updates(fields).Error)
}

func (s *GormAgentStore) ListByMachine(ctx context.Context, machineID string) ([]*api.AgentIdentity, error) {
	var rows []AgentModel
	if err := s.db.WithContext(ctx).Where("machine_id = ?", machineID).
		Order("created_at").Order("id").Find(&rows).Error; err != nil {
		return nil, err
	}
	out := make([]*api.AgentIdentity, 0, len(rows))
	for _, r := range rows {
		out = append(out, agentToAPI(r))
	}
	return out, nil
}
