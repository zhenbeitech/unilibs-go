package query

// 内存列表查询形态（ParseQuery 的姊妹门面）：同一份 ListSpec 声明、同一套
// 查询协议（q/filter/sort），但编译目标是谓词函数而非 SQL——数据不在数据库
// 里的资源清单（能力发现、注册表、字典）也能以标准协议暴露列表，不必各自
// 手写过滤。分层：filter 文法/护栏/布尔树 → 谓词闭包的编译与取值宽松文本化
// 都在姊妹包 rsql（Tree.Predicate / AsText）；本文件只做组装——解析入口、
// q 搜索闭包、排序助手。
//
// 与 SQL 形态（ParseQuery）的 ListSpec 语义差异：
//   - Search/Sortable 的值按 selector 名经 get 取值（SQL 形态是列名）；
//   - Compute 字段（SQL 伪字段）不支持内存过滤，filter 引用即 400。
//
// 记录取值口径：get(selector) 返回 nil = 缺值，缺值不命中任何条件（对齐
// SQL NULL 不参与匹配）；eq 精确匹配区分大小写，contains/q 不区分大小写
//（对齐 SQL LIKE 的常见不区分大小写排序规则）。

import (
	"fmt"
	"net/url"
	"sort"
	"strings"

	"code.zhenbei.tech/unilibs/rest/rsql"
)

// MemoryQuery 是内存列表的编译产物：filter/q 谓词 + 排序键（复用 SortSpec）。
type MemoryQuery struct {
	Match  func(get func(string) any) bool // nil = 无 filter
	Search func(get func(string) any) bool // nil = 无 q（或 spec 未声明命中字段）
	Sort   []SortSpec                      // 恒非空：sort 参数或 DefaultSort
}

// Accepts 一次性应用 q 与 filter（标准 §四：先搜索后过滤，二者正交叠加）。
func (m *MemoryQuery) Accepts(get func(string) any) bool {
	if m.Search != nil && !m.Search(get) {
		return false
	}
	return m.Match == nil || m.Match(get)
}

// ParseMemoryQuery 编译内存列表查询：filter/q/sort 三参数，方言与错误口径与
// ParseQuery 完全一致（空白视为未传、未知 selector/算子 400、护栏超限 400）。
func ParseMemoryQuery(values url.Values, spec *ListSpec) (*MemoryQuery, error) {
	defaults, err := parseDefaultSort(spec)
	if err != nil {
		return nil, err
	}
	rawFilter := values.Get("filter")
	rawQ := strings.TrimSpace(values.Get("q"))
	if len(rawQ) > MaxQLen {
		return nil, ErrQLong
	}

	out := &MemoryQuery{}
	if strings.TrimSpace(rawFilter) != "" {
		root, err := rsql.ParseTree(rawFilter, spec.Fields)
		if err != nil {
			return nil, err
		}
		match, err := root.Predicate()
		if err != nil {
			return nil, err
		}
		out.Match = match
	}
	if rawQ != "" && len(spec.Search) > 0 {
		lq := strings.ToLower(rawQ)
		out.Search = func(get func(string) any) bool {
			for _, sel := range spec.Search {
				if v := get(sel); v != nil {
					if s, ok := rsql.AsText(v); ok && strings.Contains(strings.ToLower(s), lq) {
						return true
					}
				}
			}
			return false
		}
	}

	out.Sort = defaults
	if rawSort := values.Get("sort"); strings.TrimSpace(rawSort) != "" {
		out.Sort, err = ParseSorts(rawSort, spec.Sortable)
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

// SortMemory 按排序键对内存列表原地稳定排序：数值按数值序、布尔 false<true、
// 其余按字符串序；缺值（nil）恒排末尾（升序降序皆然），键值相等保持稳定。
func SortMemory[T any](items []T, order []SortSpec, value func(item T, selector string) any) {
	if len(order) == 0 {
		return
	}
	sort.SliceStable(items, func(i, j int) bool {
		for _, k := range order {
			vi, vj := value(items[i], k.Selector), value(items[j], k.Selector)
			// 缺值恒排末尾，与方向无关（不参与 Desc 翻转）
			if vi == nil || vj == nil {
				if vi == nil && vj == nil {
					continue
				}
				return vj == nil
			}
			c, ok := compareAny(vi, vj)
			if !ok || c == 0 {
				continue
			}
			if k.Desc {
				c = -c
			}
			return c < 0
		}
		return false
	})
}

// compareAny 是排序用的宽松比较（与 rsql 的 kind 驱动比较不同，按值
// 自身类型分派）：nil 恒大（排末尾）；双方均为数值类型 → 数值序（字符串
// 不参与数值猜测，"10" 按字符串序）；布尔 false<true；其余字符串序。
func compareAny(a, b any) (int, bool) {
	if a == nil || b == nil {
		switch {
		case a == nil && b == nil:
			return 0, true
		case a == nil:
			return 1, true
		default:
			return -1, true
		}
	}
	if fa, ok := numericValue(a); ok {
		if fb, ok2 := numericValue(b); ok2 {
			switch {
			case fa < fb:
				return -1, true
			case fa > fb:
				return 1, true
			}
			return 0, true
		}
	}
	if sa, ok := a.(string); ok {
		if sb, ok2 := b.(string); ok2 {
			return strings.Compare(sa, sb), true
		}
	}
	if ba, ok := a.(bool); ok {
		if bb, ok2 := b.(bool); ok2 {
			switch {
			case !ba && bb:
				return -1, true
			case ba && !bb:
				return 1, true
			}
			return 0, true
		}
	}
	return strings.Compare(fmt.Sprint(a), fmt.Sprint(b)), true
}

// numericValue 只认数值类型（字符串不猜），供排序路径使用。
func numericValue(v any) (float64, bool) {
	switch t := v.(type) {
	case float64:
		return t, true
	case float32:
		return float64(t), true
	case int:
		return float64(t), true
	case int8:
		return float64(t), true
	case int16:
		return float64(t), true
	case int32:
		return float64(t), true
	case int64:
		return float64(t), true
	case uint:
		return float64(t), true
	case uint8:
		return float64(t), true
	case uint16:
		return float64(t), true
	case uint32:
		return float64(t), true
	case uint64:
		return float64(t), true
	}
	return 0, false
}
