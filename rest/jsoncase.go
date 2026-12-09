package rest

// JSON 键名 snake_case 归一（REST 标准 §五.3：JSON 字段请求与响应全局 snake_case）。
// 面向「转发/聚合型服务」：上游 JSON（常见 camelCase）在出网前深度归一键名，
// 使信封与上游载荷同一命名规约。只处理**已解析的 JSON 泛型树**
// （map[string]any / []any / 标量）——契约 struct 走自身的 json tag，不经过这里。

import (
	"strings"
	"unicode"
)

// SnakeKeys 深度归一 JSON 泛型树的键名并返回新树（不改输入）：
//   - camelCase → snake_case（hotelName → hotel_name）；
//   - 缩写词整词小写（hotelID → hotel_id、URLPath → url_path、URL → url）；
//   - 已是 snake_case 的键幂等不变（foo_bar 原样）；无大小写的键（中文等）原样；
//   - 数字不切词（line1Price → line1_price）。
//
// 冲突防御：同一对象内两个键归一后同名（如 fooBar 与 foo_bar 并存）、或某键的
// 归一结果撞上另一原键时，该冲突组**保留原键**——不做静默合并、不丢数据、
// 结果与遍历顺序无关。值递归归一（嵌套 map/数组全深度）。
// 非容器值原样返回；nil map/nil 切片归一为空容器。
func SnakeKeys(v any) any {
	switch t := v.(type) {
	case map[string]any:
		return snakeMap(t)
	case []any:
		out := make([]any, len(t))
		for i, item := range t {
			out[i] = SnakeKeys(item)
		}
		return out
	}
	return v
}

func snakeMap(m map[string]any) map[string]any {
	originals := make(map[string]struct{}, len(m))
	targets := make(map[string][]string, len(m))
	for k := range m {
		originals[k] = struct{}{}
		t := CamelToSnake(k)
		targets[t] = append(targets[t], k)
	}
	out := make(map[string]any, len(m))
	for k, val := range m {
		t := CamelToSnake(k)
		_, clashWithOriginal := originals[t]
		if len(targets[t]) > 1 || (clashWithOriginal && t != k) {
			out[k] = SnakeKeys(val) // 冲突组保留原键
			continue
		}
		out[t] = SnakeKeys(val)
	}
	return out
}

// CamelToSnake 单个键名 camelCase → snake_case（unicode 感知）：
// 小写/数字后遇大写 → 断词；大写串后跟「大写+小写」→ 串末断词（URLPath → url_path）；
// 连续大写整词小写（hotelID → hotel_id）。已是 snake/无大小写的输入幂等返回。
func CamelToSnake(s string) string {
	runes := []rune(s)
	var b strings.Builder
	b.Grow(len(runes) + 4)
	for i, r := range runes {
		if !unicode.IsUpper(r) {
			b.WriteRune(r)
			continue
		}
		// r 是大写：判定断词位置
		if i > 0 {
			prev := runes[i-1]
			nextLower := i+1 < len(runes) && unicode.IsLower(runes[i+1])
			if unicode.IsLower(prev) || unicode.IsDigit(prev) ||
				(unicode.IsUpper(prev) && nextLower) {
				b.WriteByte('_')
			}
		}
		b.WriteRune(unicode.ToLower(r))
	}
	return b.String()
}
