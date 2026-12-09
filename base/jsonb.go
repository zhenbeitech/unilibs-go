package base

import (
	"database/sql/driver"
	"encoding/json"
)

// JSONB 公共值类型：按列语义区分对象/数组两种空值形态。
// 为什么不做一个通用 JSONB：空值统一写 '{}' 会污染数组列（显式写值会让建表
// DEFAULT 不生效，下游 jsonb_array_elements 直接崩）；空值写 nil 落 NULL 又会
// 撞 NOT NULL 列。按列语义拆两型，零值即各自的合法空值，Value() 永远落合法
// jsonb——注释与实现一致，不存在第三种空值路径。

// JSONObject 按列语义为「对象」的 jsonb 值。
// 用于对象语义的 jsonb 列（如 payload/extra/profile…）。
type JSONObject json.RawMessage

// Value 写库：零值（未设置）落空对象 '{}'。
func (o JSONObject) Value() (driver.Value, error) {
	if len(o) == 0 {
		return "{}", nil
	}

	return string(o), nil
}

// Scan 读库：NULL/未知形态回落空对象（不炸，语义由列 NOT NULL 保证）。
func (o *JSONObject) Scan(v any) error {
	switch b := v.(type) {
	case []byte:
		*o = append((*o)[0:0], b...)
	case string:
		*o = JSONObject(b)
	default:
		*o = JSONObject("{}")
	}

	return nil
}

// JSONArray 按列语义为「数组」的 jsonb 值。
// 用于数组语义的 jsonb 列（如 tags/aliases/images…）。
type JSONArray json.RawMessage

// Value 写库：零值（未设置）落空数组 '[]'。
func (a JSONArray) Value() (driver.Value, error) {
	if len(a) == 0 {
		return "[]", nil
	}

	return string(a), nil
}

// Scan 读库：NULL/未知形态回落空数组。
func (a *JSONArray) Scan(v any) error {
	switch b := v.(type) {
	case []byte:
		*a = append((*a)[0:0], b...)
	case string:
		*a = JSONArray(b)
	default:
		*a = JSONArray("[]")
	}

	return nil
}
