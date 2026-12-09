package pagination

// cursor 模式分页协议件（REST 标准 §四.5，Kotlin CursorPage；可选、默认不启用）：
// 请求 limit/cursor，响应 {data, next_cursor}；游标不透明禁解析——本包提供
// 版本化编解码（EncodeCursor/DecodeCursor），生成/取值语义（排序键从末行取）
// 由资源端点接线。面向移动端无限流、超大/实时变化集合（offset 深翻页漂移、
// count 昂贵）；不承诺 total；next_cursor 为 null = 显式到底。
// limit 钳制与 offset 模式 size 同口径（缺省 20、上限 100、越界钳制不报错）。
//
// 选型语义定标（2026-10-27，标准 §四.5）：排序键必须含唯一列兜底（MUST，
// 如 sort=created_at,-id——并列键下翻页会丢/重记录，EnsureUniqueSortKey
// 把这条 MUST 落成库件）；cursor 过期/非法 → 400 invalid cursor
// （最小语义：不自动降级、不静默回首页，客户端重新拉首页）。

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// ErrInvalidCursor 过期/非法 cursor（标准 §四.5 定标 400 invalid cursor 的
// 错误哨兵——DecodeCursor 一切失败归一到这里，HTTP 边界映射 400）。
var ErrInvalidCursor = errors.New("invalid cursor")

// CursorPage 是 cursor 模式分页信封：next_cursor 恒出网，到底显式 null。
type CursorPage[T any] struct {
	Data       []T     `json:"data"`
	NextCursor *string `json:"next_cursor"`
}

// CursorOf 装配信封（Kotlin CursorPage.of）；nil data 归一为 []。
func CursorOf[T any](data []T, next *string) *CursorPage[T] {
	if data == nil {
		data = []T{}
	}
	return &CursorPage[T]{Data: data, NextCursor: next}
}

// NoCursor 是到底页游标（序列化为 next_cursor: null）。
func NoCursor() *string { return nil }

// ParseLimit 钳制 limit 到合法区间（Kotlin CursorPage.parseLimit）：<1 → 20；>100 → 100。
func ParseLimit(limit int) int {
	if limit < 1 {
		return DefaultSize
	}
	if limit > MaxSize {
		return MaxSize
	}
	return limit
}

// EnsureUniqueSortKey 守卫标准 §四.5 MUST：排序 selector 列表必须含唯一列
// 兜底（如 sort=created_at,-id）——纯并列键翻页丢/重记录。selectors 是端点
// 生效的排序 selector 序列（query.ParseSorts 产物取 Selector 字段）；unique
// 是该资源的唯一列 selector（如 "id"）。命中任一唯一列即通过；未命中或
// selectors 为空 → 错误（400 语义，端点接线期即拦，不带病出网）。
func EnsureUniqueSortKey(selectors []string, unique ...string) error {
	if len(selectors) == 0 {
		return errors.New("sort is required for cursor pagination")
	}
	present := make(map[string]struct{}, len(selectors))
	for _, s := range selectors {
		present[s] = struct{}{}
	}
	for _, u := range unique {
		if _, ok := present[u]; ok {
			return nil
		}
	}
	if len(unique) == 0 {
		return errors.New("sort must include a unique tiebreaker column")
	}
	return fmt.Errorf("sort must include a unique tiebreaker column (one of: %s)", strings.Join(unique, ", "))
}

// cursorPayload 不透明 cursor 的内部结构：格式版本号 + 排序键取值序列
// （按 sort 顺序取自当前页末行）。V 变更即破坏 cursor 兼容——解码侧拒识
// 旧版（过期即 400，客户端重拉首页，正是 §四.5 的最小语义）。
type cursorPayload struct {
	V int   `json:"v"`
	K []any `json:"k"`
}

const cursorVersion = 1

// EncodeCursor 把排序键取值序列编码为不透明 cursor：JSON + URL-safe
// base64（无填充，可直接进 query）。keyValues 须可 JSON 序列化（字符串/
// 数值/time.Time 等；时间序列化为 RFC3339 字符串）。
func EncodeCursor(keyValues []any) (string, error) {
	b, err := json.Marshal(cursorPayload{V: cursorVersion, K: keyValues})
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// DecodeCursor 把不透明 cursor 解回排序键取值序列。一切失败（非 base64/
// 内容损坏/版本不识/空串）归一为 ErrInvalidCursor（400 invalid cursor，
// 不降级不回首页）。JSON 数值回读为 float64、时间回读为字符串——资源侧
// 按自身排序键类型重定型后使用。
func DecodeCursor(cursor string) ([]any, error) {
	if strings.TrimSpace(cursor) == "" {
		return nil, ErrInvalidCursor
	}
	b, err := base64.RawURLEncoding.DecodeString(cursor)
	if err != nil {
		return nil, ErrInvalidCursor
	}
	var p cursorPayload
	if err := json.Unmarshal(b, &p); err != nil || p.V != cursorVersion {
		return nil, ErrInvalidCursor
	}
	return p.K, nil
}
