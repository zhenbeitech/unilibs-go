package local

import (
	"database/sql/driver"
	"encoding/json"
)

// Attributes 是模块内的 JSON 扩展列类型，实现 driver.Valuer 使 gorm 序列化器
// 与裸 assignments 两条路都写入 JSON。
type Attributes map[string]any

// Value implements driver.Valuer.
func (a Attributes) Value() (driver.Value, error) {
	if a == nil {
		return nil, nil
	}
	return json.Marshal(a)
}
