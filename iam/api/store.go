package api

import (
	"context"
	"fmt"
)

// Record 是身份存储的完整行：通用身份字段 + 口令摘要。
// Attributes 是不透明扩展袋，存储实现决定它落到哪些列/键。
type Record struct {
	Identity
	PasswordHash string
}

// IdentityStore 是身份主数据的持久化契约（local 引擎与远端影子目录共同消费）。
// 实现必须把"记录不存在/唯一冲突"分别归一为 ErrNotFound / ErrConflict，
// 实现方只认这两个信号。
type IdentityStore interface {
	Create(ctx context.Context, rec *Record) error
	Get(ctx context.Context, id string) (*Record, error)
	GetByIdentifier(ctx context.Context, identifier string) (*Record, error)
	ListByIDs(ctx context.Context, ids []string) ([]*Record, error)
	Count(ctx context.Context) (int64, error)
	// Update 按 fields 白名单局部更新，合法键：display_name、email、phone、avatar、
	// status、attributes（整体替换）、password_hash；其余键必须忽略或报错。
	Update(ctx context.Context, id string, fields map[string]any) error
}

// updateFields 是 IdentityStore.Update 允许的字段白名单。
var updateFields = map[string]bool{
	"display_name": true, "email": true, "phone": true, "avatar": true,
	"status": true, "attributes": true, "password_hash": true,
}

// CheckFields 校验 IdentityStore.Update 的字段白名单，供自备存储的宿主复用。
func CheckFields(fields map[string]any) error {
	for k := range fields {
		if !updateFields[k] {
			return fmt.Errorf("iam/api: 不支持的更新字段 %q", k)
		}
	}
	return nil
}
