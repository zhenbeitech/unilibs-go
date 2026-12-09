package local

import (
	"context"
	"errors"
	"strings"
	"time"

	"gorm.io/gorm"

	api "code.zhenbei.tech/unilibs/iam/api"
)

// IdentityModel 是默认 GORM store 的身份行，表 iam_identities（默认建表 SQL 见
// migrations/）。宿主用自己的表时不必使用本类型，实现 api.IdentityStore 即可。
// BackendTier / PrincipalType 是 EIAM 扩展列（0003）：分层读写走 IdentityTierStore
// 能力接口，不进 api.Record 契约（空 = 不分层 / user，旧行为零感知）。
// PhoneIdx 是手机号盲索引列（0006，2026-10 凭证批次）：装配 PhoneCrypto 时与
// phone 密文同语句落库（HMAC-SHA256 小写 hex）；NULL = 未回填/未装配（明文）。
// phone 列宽 128 容纳 v1: 密文（32 字符明文 → 3+4*ceil(60/3)=83，取 128，对齐
// Kotlin iam_identities_p1_phone_blind_index）。
// TotpSecret/TotpEnabled 是 local TOTP MFA 列（0007，2026-10 MFA 批次，对齐
// Kotlin iam_identities 同名两列）：secret 空串/NULL = 从未 setup（停用时一并
// 清除）；读写走 TotpStore 能力接口，不进 api.Record 契约（未启用 = 旧行为零
// 感知）。
type IdentityModel struct {
	ID            string     `gorm:"primaryKey;size:36"`
	Identifier    string     `gorm:"uniqueIndex;size:255"`
	DisplayName   string     `gorm:"size:255"`
	Email         string     `gorm:"size:255"`
	Phone         string     `gorm:"size:128"`
	PhoneIdx      *string    `gorm:"column:phone_idx;size:64"`
	Avatar        string     `gorm:"size:512"`
	Status        string     `gorm:"size:36;default:normal"`
	PasswordHash  string     `gorm:"size:255"`
	BackendTier   string     `gorm:"column:backend_tier;size:16;default:''"`
	PrincipalType string     `gorm:"column:principal_type;size:16;default:'user'"`
	TotpSecret    *string    `gorm:"column:totp_secret;size:64"`
	TotpEnabled   bool       `gorm:"column:totp_enabled;default:false"`
	Attributes    Attributes `gorm:"serializer:json"`
	CreatedAt     time.Time  `gorm:"column:created_at"`
	UpdatedAt     time.Time  `gorm:"column:updated_at"`
}

func (IdentityModel) TableName() string { return "iam_identities" }

// GormIdentityStore 是 api.IdentityStore 的默认实现。
type GormIdentityStore struct {
	db *gorm.DB
	// phoneCrypto 装配时 phone 列读写静态加密：写侧密文 + phone_idx 同语句
	// 落库，读侧解密回明文（无 v<数字>: 前缀的存量行原样透传）。nil = 明文。
	phoneCrypto *PhoneCrypto
}

func NewGormIdentityStore(db *gorm.DB) *GormIdentityStore { return &GormIdentityStore{db: db} }

// SetPhoneCrypto 注入手机号静态加密套件（localiam.WithPhoneCrypto 经
// PhoneCryptoStore 能力接口调用；构造后、服役前）。
func (s *GormIdentityStore) SetPhoneCrypto(pc *PhoneCrypto) { s.phoneCrypto = pc }

// normalizeStoreErr 把"记录不存在/唯一冲突"归一为 api.ErrNotFound / api.ErrConflict。
// 唯一冲突除 gorm 翻译外再做方言字符串兜底：宿主的 gorm.Open 可能未开
// TranslateError，sqlite/pg/mysql 的原始错误文案各异。
func normalizeStoreErr(err error) error {
	switch {
	case errors.Is(err, gorm.ErrRecordNotFound):
		return api.ErrNotFound
	case errors.Is(err, gorm.ErrDuplicatedKey), isDuplicateConstraint(err):
		return api.ErrConflict
	}
	return err
}

func isDuplicateConstraint(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "UNIQUE constraint failed") || // sqlite
		strings.Contains(msg, "duplicate key value") || // pg
		strings.Contains(msg, "Error 1062") || // mysql
		strings.Contains(msg, "CONFLICT") // pg 常量态
}

// toModel 组装身份行（装配加密时 phone 列落 v1: 密文 + phone_idx 盲索引
// 同语句写入；空号 idx 落 NULL）。
func (s *GormIdentityStore) toModel(rec *api.Record) (IdentityModel, error) {
	m := IdentityModel{
		ID: rec.ID, Identifier: rec.Identifier, DisplayName: rec.DisplayName,
		Email: rec.Email, Phone: rec.Phone, Avatar: rec.Avatar, Status: rec.Status,
		PasswordHash: rec.PasswordHash, Attributes: Attributes(rec.Attributes),
	}
	if s.phoneCrypto != nil {
		ct, err := s.phoneCrypto.Encrypt(rec.Phone)
		if err != nil {
			return IdentityModel{}, err
		}
		idx, err := s.phoneCrypto.Index(rec.Phone)
		if err != nil {
			return IdentityModel{}, err
		}
		m.Phone = ct
		if idx != "" {
			m.PhoneIdx = &idx
		}
	}
	return m, nil
}

// toRecord 还原 api.Record（装配加密时 phone 列解密回明文；无版本前缀的
// 存量明文行原样透传——渐进迁移读侧兼容）。
func (s *GormIdentityStore) toRecord(m *IdentityModel) (*api.Record, error) {
	phone := m.Phone
	if s.phoneCrypto != nil {
		plain, err := s.phoneCrypto.Decrypt(m.Phone)
		if err != nil {
			return nil, err
		}
		phone = plain
	}
	return &api.Record{
		Identity: api.Identity{
			ID: m.ID, Identifier: m.Identifier, DisplayName: m.DisplayName,
			Email: m.Email, Phone: phone, Avatar: m.Avatar, Status: m.Status,
			Attributes: map[string]any(m.Attributes),
		},
		PasswordHash: m.PasswordHash,
	}, nil
}

func (s *GormIdentityStore) Create(ctx context.Context, rec *api.Record) error {
	m, err := s.toModel(rec)
	if err != nil {
		return err
	}
	if err := s.db.WithContext(ctx).Create(&m).Error; err != nil {
		return normalizeStoreErr(err)
	}
	out, err := s.toRecord(&m)
	if err != nil {
		return err
	}
	*rec = *out
	return nil
}

func (s *GormIdentityStore) Get(ctx context.Context, id string) (*api.Record, error) {
	var m IdentityModel
	if err := s.db.WithContext(ctx).First(&m, "id = ?", id).Error; err != nil {
		return nil, normalizeStoreErr(err)
	}
	return s.toRecord(&m)
}

func (s *GormIdentityStore) GetByIdentifier(ctx context.Context, identifier string) (*api.Record, error) {
	var m IdentityModel
	if err := s.db.WithContext(ctx).First(&m, "identifier = ?", identifier).Error; err != nil {
		return nil, normalizeStoreErr(err)
	}
	return s.toRecord(&m)
}

func (s *GormIdentityStore) ListByIDs(ctx context.Context, ids []string) ([]*api.Record, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	var ms []IdentityModel
	if err := s.db.WithContext(ctx).Where("id IN ?", ids).Find(&ms).Error; err != nil {
		return nil, err
	}
	out := make([]*api.Record, 0, len(ms))
	for i := range ms {
		rec, err := s.toRecord(&ms[i])
		if err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, nil
}

func (s *GormIdentityStore) Count(ctx context.Context) (int64, error) {
	var n int64
	err := s.db.WithContext(ctx).Model(&IdentityModel{}).Count(&n).Error
	return n, err
}

func (s *GormIdentityStore) Update(ctx context.Context, id string, fields map[string]any) error {
	if err := api.CheckFields(fields); err != nil {
		return err
	}
	if len(fields) == 0 {
		return nil
	}
	// attributes 需经 Valuer 落 JSON，裸 map 会卡在 driver 序列化。
	if attrs, ok := fields["attributes"].(map[string]any); ok {
		fields["attributes"] = Attributes(attrs)
	}
	// phone 装配加密时改写为密文并同语句更新 phone_idx（CheckFields 之后追加，
	// 不进调用方白名单；清空号 → idx 置 NULL）。
	if plain, ok := fields["phone"].(string); ok && s.phoneCrypto != nil {
		ct, err := s.phoneCrypto.Encrypt(plain)
		if err != nil {
			return err
		}
		idx, err := s.phoneCrypto.Index(plain)
		if err != nil {
			return err
		}
		fields["phone"] = ct
		if idx != "" {
			fields["phone_idx"] = idx
		} else {
			fields["phone_idx"] = nil
		}
	}
	res := s.db.WithContext(ctx).Model(&IdentityModel{}).Where("id = ?", id).Updates(fields)
	if res.Error != nil {
		return normalizeStoreErr(res.Error)
	}
	if res.RowsAffected == 0 {
		return api.ErrNotFound
	}
	return nil
}

// ---- TotpStore（local TOTP MFA，2026-10 MFA 批次；iam_identities 的
// totp_secret/totp_enabled 两列，迁移 0007）----

// GetTotp 读身份行的 TOTP 密钥与启用开关（api 契约见 local/mfa.go）。
func (s *GormIdentityStore) GetTotp(ctx context.Context, identityID string) (string, bool, error) {
	var row struct {
		Secret  *string `gorm:"column:totp_secret"`
		Enabled bool    `gorm:"column:totp_enabled"`
	}
	err := s.db.WithContext(ctx).Model(&IdentityModel{}).
		Where("id = ?", identityID).
		Select("totp_secret, totp_enabled").Scan(&row).Error
	if err != nil {
		return "", false, normalizeStoreErr(err)
	}
	// Scan 不报缺行错误，补计数确认存在性（primaryIdentifierOf 同款纪律）。
	var n int64
	if err := s.db.WithContext(ctx).Model(&IdentityModel{}).
		Where("id = ?", identityID).Count(&n).Error; err != nil {
		return "", false, err
	}
	if n == 0 {
		return "", false, api.ErrNotFound
	}
	if row.Secret == nil {
		return "", row.Enabled, nil
	}
	return *row.Secret, row.Enabled, nil
}

// GetTotpEnabled 只读启用开关（登录门判定腿，不取密钥）。
func (s *GormIdentityStore) GetTotpEnabled(ctx context.Context, identityID string) (bool, error) {
	_, enabled, err := s.GetTotp(ctx, identityID)
	return enabled, err
}

// UpdateTotp 更新密钥/开关（nil 指针 = 该字段不动；secret 指空串 = 清除密钥，
// 落 NULL——「从未 setup」语义）。缺行 → ErrNotFound。
func (s *GormIdentityStore) UpdateTotp(ctx context.Context, identityID string, secret *string, enabled *bool) error {
	fields := map[string]any{}
	if secret != nil {
		if *secret == "" {
			fields["totp_secret"] = nil
		} else {
			fields["totp_secret"] = *secret
		}
	}
	if enabled != nil {
		fields["totp_enabled"] = *enabled
	}
	if len(fields) == 0 {
		// 无可写字段：仅确认身份存在。
		var n int64
		if err := s.db.WithContext(ctx).Model(&IdentityModel{}).
			Where("id = ?", identityID).Count(&n).Error; err != nil {
			return err
		}
		if n == 0 {
			return api.ErrNotFound
		}
		return nil
	}
	res := s.db.WithContext(ctx).Model(&IdentityModel{}).
		Where("id = ?", identityID).Updates(fields)
	if res.Error != nil {
		return normalizeStoreErr(res.Error)
	}
	if res.RowsAffected == 0 {
		// gorm Updates 对「值与现值相同」的行可能报 0 行：补存在性判定，
		// 幂等重写不得伪装成缺行。
		var n int64
		if err := s.db.WithContext(ctx).Model(&IdentityModel{}).
			Where("id = ?", identityID).Count(&n).Error; err != nil {
			return err
		}
		if n == 0 {
			return api.ErrNotFound
		}
	}
	return nil
}
