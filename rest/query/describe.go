package query

// describe.go——ListSpec → OpenAPI description 三件套渲染（标准 §十二.3：
// 列表端点 description 必写 q 命中字段集、filter selector 白名单（含伪字段
// 语义）、默认排序）。声明即文档：ListSpec 是端点查询能力的单一事实源，
// Describe 把它渲染成可直接粘进 OpenAPI/Swagger description 的文本，
// 消灭手写文档与声明漂移（约束入口在 sort 解析与白名单校验，此处只读渲染）。

import (
	"slices"
	"strings"

	"code.zhenbei.tech/unilibs/rest/rsql"
)

// opDisplayOrder 算子展示序（rsql 归一码）：eq/ne/in/out/contains/比较族，
// 与标准 §四.2 能力表的阅读顺序一致。
var opDisplayOrder = []string{"eq", "ne", "in", "out", "contains", "gt", "ge", "lt", "le"}

// Describe 渲染列表端点的查询协议说明（多行纯文本，直接放 OpenAPI
// description）。确定性输出：selector/排序列按字典序，算子按 opDisplayOrder。
func (s *ListSpec) Describe() string {
	if s == nil {
		return ""
	}
	var b strings.Builder
	b.WriteString("查询协议：q=搜索（自由文本），filter=RSQL 子集过滤（AND 用 ;、OR 用 ,、括号分组），sort=排序（- 前缀降序）。")
	b.WriteByte('\n')
	if s.CursorMode { // §十二.3：cursor 模式启用与否必须在 description 标注
		b.WriteString("分页：cursor 模式（limit/cursor；limit 同口径钳制、next_cursor 到底为 null；排序键必须含唯一列兜底，如 sort=created_at,-id）。")
	} else {
		b.WriteString("分页：offset 模式（page/size，1-based，size 缺省 20 上限 100、越界钳制不报错）。")
	}
	b.WriteByte('\n')

	if len(s.Search) > 0 {
		cols := slices.Clone(s.Search)
		slices.Sort(cols)
		b.WriteString("q 命中字段：" + strings.Join(cols, "、") + "。")
	} else {
		b.WriteString("q：不支持（本端点未声明命中字段）。")
	}
	b.WriteByte('\n')

	if len(s.Fields) > 0 {
		b.WriteString("filter 可用 selector 与算子（未知 selector 或违禁算子 → 400）：\n")
		for _, sel := range sortedSelectors(s.Fields) {
			f := s.Fields[sel]
			b.WriteString("  - " + sel + "：" + strings.Join(displayOps(f.Ops), "、"))
			if note := s.FieldNotes[sel]; note != "" {
				b.WriteString("（" + note + "）")
			}
			b.WriteByte('\n')
		}
	} else {
		b.WriteString("filter：不支持（未声明可过滤字段）。\n")
	}

	sorted := sortedSortables(s.Sortable)
	line := "sort 可用字段：" + strings.Join(sorted, "、")
	if s.DefaultSort != "" {
		line += "；默认排序：" + s.DefaultSort
	}
	line += "。"
	b.WriteString(line)
	return b.String()
}

// displayOps 归一码 → wire 符号（rsql.OpSymbol），按 opDisplayOrder 出序；
// 未识码（消费方自定义算子）按原序追加不丢声明。
func displayOps(ops []string) []string {
	known := make([]string, 0, len(ops))
	var unknown []string
	for _, want := range opDisplayOrder {
		if slices.Contains(ops, want) {
			known = append(known, rsql.OpSymbol(want))
		}
	}
	for _, op := range ops {
		if !slices.Contains(opDisplayOrder, op) {
			unknown = append(unknown, rsql.OpSymbol(op))
		}
	}
	return append(known, unknown...)
}

func sortedSelectors(fields map[string]rsql.FieldSpec) []string {
	out := make([]string, 0, len(fields))
	for sel := range fields {
		out = append(out, sel)
	}
	slices.Sort(out)
	return out
}

func sortedSortables(sortable map[string]string) []string {
	out := make([]string, 0, len(sortable))
	for sel := range sortable {
		out = append(out, sel)
	}
	slices.Sort(out)
	return out
}
