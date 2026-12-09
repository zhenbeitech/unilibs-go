package base

import (
	"database/sql/driver"
	"encoding/json"
)

// Attribute 是实体的 JSON 扩展字段（map 形态）。实现 driver.Valuer：
// 无论走 gorm 序列化器还是裸 assignments 更新，都以 JSON 写入列。
type Attribute map[string]any

// Value implements driver.Valuer.
func (a Attribute) Value() (driver.Value, error) {
	if a == nil {
		return nil, nil
	}
	return json.Marshal(a)
}
