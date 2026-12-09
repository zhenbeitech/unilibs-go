package api

import (
	"context"
	"time"
)

// 标识类型常量（开放类型集，小写字符串；社交标识宿主自定义，如
// wechat_openid/wechat_unionid/dingtalk_unionid/…。openid 类存在 appid 二义性
// 的，用复合类型名编码 scope（如 "wechat_openid:wx123"），保持 (type, value)
// 全局唯一不撞车）。
const (
	IdentifierTypePhone    = "phone"
	IdentifierTypeEmail    = "email"
	IdentifierTypeUsername = "username"
)

// Identifier 是挂在身份上的扩展登录标识（DESIGN-EIAM §2.5）。Type 是开放类型
// 集（小写字符串），Value 是标识值（手机号/邮箱/社交 openid 等，格式由宿主
// 约定）。既有 iam_identities.identifier 列保持为主标识兼容——解析顺序全文
// 唯一定死：主标识列为第一级（精确命中即用，与未装配时的既有路径逐字节
// 相同），标识表为第二级（phone > email > 其余按注册序）。
type Identifier struct {
	Type      string    `json:"type"`
	Value     string    `json:"value"`
	CreatedAt time.Time `json:"created_at"`
}

// IdentifierStore 是多标识目录存储。两键空间（标识表 (type,value) 唯一索引 vs
// 主标识列唯一索引）互不知晓，一致性由写入侧双向查重 + phone 单向联动保证
// （DESIGN-EIAM §4.3；默认 GORM 实现内置该语义，自备存储需对齐）：
//   - Link(type=phone, v)：标识表 (phone,v) 被他人占用 → ErrConflict；该值被
//     他人主标识列占用 → ErrConflict（归一占用语义，不区分键空间）；通过后
//     写标识表，且主标识列为空或等于 v 时回填为 v——非空且 ≠ v 时只写标识表、
//     不回填也不冲突（否则以 username/email 为主标识的账号永远无法挂 phone）。
//     同身份重复挂载幂等 nil。其余类型不动主标识列。
//   - Unlink(type=phone, v)：仅当主标识列 == v 时才清空主标识列（手机号换绑
//     释放旧值；主标识列是非 phone 格式时不动，避免误清主登录键）；不存在
//     幂等 nil。
//
// merge/retire（同自然人多身份合并/退役）不做：多企业身份按 identity + 多条
// membership 建模，业务数据永不跨身份合并（设计裁剪，见 README「本期不做」）。
type IdentifierStore interface {
	// Link 挂标识（跨键空间双向查重 + phone 联动主标识列，语义见上）。
	Link(ctx context.Context, identityID string, ident Identifier) error
	// Unlink 按类型+值摘除（手机号改挂释放旧值）；不存在幂等 nil。
	Unlink(ctx context.Context, identityID, idType, value string) error
	ListByIdentity(ctx context.Context, identityID string) ([]Identifier, error)
	// Resolve 命中返回 identity_id；idType 非空精确匹配，为空按优先级
	// phone > email > 其余按注册序（优先级硬编码 phone 最高）。
	// 未命中 → ErrNotFound。
	Resolve(ctx context.Context, idType, value string) (string, error)
}
