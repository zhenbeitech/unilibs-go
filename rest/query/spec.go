package query

// 声明式资源 adapter（REST 标准 §四.2「每个资源的 filter 必须实现」的 Go 形态）：
// 资源只声明 ListSpec（selector/operator 双白名单 + q 命中列 + 排序白名单 +
// 默认排序），ParseQuery 编译参数化 SQL（gorm 形态）。手写校验分支的 Visitor
// 形态见 rsql.ParseFilter（Kotlin RsqlFilters 的直译场景）。RSQL 文法/护栏/
// 字面量转换在姊妹包 rsql。

import (
	"errors"
	"fmt"
	"net/url"
	"strings"

	"code.zhenbei.tech/unilibs/rest/rsql"
)

// ErrBadSpec 是 ListSpec 配置错误（DefaultSort 缺失/不在白名单）——500 语义，
// 由 IsSpecError 判别；其余解析错误（语法/护栏/白名单/字面量）恒 400 语义。
var ErrBadSpec = errors.New("query spec misconfigured")

// IsSpecError 判别 spec 配置错误（HTTP 边界映射 500；false = 客户端输入 400）。
func IsSpecError(err error) bool { return errors.Is(err, ErrBadSpec) }

// MaxQLen 是 q 搜索词的长度上限（字节）——与 filter 的 4096 护栏同一纪律：
// 超长输入不进 LIKE 模式/内存扫描，超限 → 400（ErrQLong）。
const MaxQLen = 256

// ErrQLong q 超长（400 语义，文案与 filter 的 "filter is too complex" 同族）。
var ErrQLong = errors.New("q is too long")

// ListSpec 是一个列表资源的查询能力声明（标准 §四.2「每个资源的 adapter」）。
type ListSpec struct {
	Fields   map[string]rsql.FieldSpec // filter selector 白名单；未知 selector → 400
	Search   []string                  // q 命中列（LIKE %x% OR 组合）；空 = 不支持 q
	Sortable map[string]string         // sort selector 白名单：selector → SQL 列
	// DefaultSort 是端点默认排序（标准 §四.6 必填），**selector 语法**
	//（如 "-created_at,-id"），字段须在 Sortable 白名单内；不是 SQL 片段。
	DefaultSort string
	// CursorMode 声明端点是否启用 cursor 分页（§四.5 可选件；§十二.3 的
	// OpenAPI 必注项）——Describe 渲染进 description。启用端点接线时应经
	// pagination.EnsureUniqueSortKey 守卫唯一列兜底，翻页条件走 KeysetWhere。
	CursorMode bool
	// FieldNotes 是 selector 的补充语义说明（仅用于 OpenAPI 契约面 description，
	// 典型用途：伪字段/组合字段的取值语义）。键与 Fields 一致。
	FieldNotes map[string]string
}

// Compiled 是 SQL 编译产物：可直接交给 gorm ——
//
//	if q.Where != "" { db = db.Where(q.Where, q.Args...) }
//	db = db.Order(q.Order)
type Compiled struct {
	Where string // 空 = 无条件
	Args  []any
	Order string // 恒非空：sort 合法化结果，或 DefaultSort
	// Sorts 是生效排序（sort 参数解析产物或 DefaultSort），selector 形态——
	// keyset 分页（KeysetWhere）从这里取排序键序，与 cursor 信封共用口径。
	Sorts []SortSpec
}

// ParseQuery 从 query 参数编译 filter/q/sort（标准 §四）。filter/q 空白视为未传。
// filter 方言（OR 归约/护栏/通配口径）见 rsql 包；sort 与 DefaultSort 统一
// selector 语法，经 Sortable 映射为列。
func ParseQuery(values url.Values, spec *ListSpec) (*Compiled, error) {
	defaults, err := parseDefaultSort(spec)
	if err != nil {
		return nil, err
	}
	out := &Compiled{}

	rawFilter := values.Get("filter")
	rawQ := strings.TrimSpace(values.Get("q"))
	if len(rawQ) > MaxQLen {
		return nil, ErrQLong
	}

	var filterArgs []any
	if strings.TrimSpace(rawFilter) != "" {
		root, err := rsql.ParseTree(rawFilter, spec.Fields)
		if err != nil {
			return nil, err
		}
		out.Where, filterArgs, err = root.SQL()
		if err != nil {
			return nil, err
		}
	}
	if rawQ != "" && len(spec.Search) > 0 {
		searchWhere, searchArgs := compileSearch(rawQ, spec.Search)
		if out.Where != "" {
			out.Where = "(" + searchWhere + ") AND (" + out.Where + ")"
			filterArgs = append(searchArgs, filterArgs...)
		} else {
			out.Where, filterArgs = "("+searchWhere+")", searchArgs
		}
	}
	out.Args = filterArgs

	order := defaults
	if rawSort := values.Get("sort"); strings.TrimSpace(rawSort) != "" {
		order, err = ParseSorts(rawSort, spec.Sortable)
		if err != nil {
			return nil, err
		}
	}
	out.Order = compileOrder(order, spec.Sortable)
	out.Sorts = order
	return out, nil
}

// parseDefaultSort 校验并解析默认排序（必填 + selector 语法 + Sortable 白名单）。
func parseDefaultSort(spec *ListSpec) ([]SortSpec, error) {
	if strings.TrimSpace(spec.DefaultSort) == "" {
		return nil, fmt.Errorf("%w: DefaultSort is required", ErrBadSpec)
	}
	specs, err := ParseSorts(spec.DefaultSort, spec.Sortable)
	if err != nil {
		return nil, fmt.Errorf("%w: DefaultSort %q: %v", ErrBadSpec, spec.DefaultSort, err)
	}
	return specs, nil
}

func compileOrder(specs []SortSpec, sortable map[string]string) string {
	parts := make([]string, 0, len(specs))
	for _, s := range specs {
		dir := " ASC"
		if s.Desc {
			dir = " DESC"
		}
		parts = append(parts, sortable[s.Selector]+dir)
	}
	return strings.Join(parts, ", ")
}

func compileSearch(q string, columns []string) (string, []any) {
	parts := make([]string, 0, len(columns))
	args := make([]any, 0, len(columns))
	for _, col := range columns {
		parts = append(parts, col+" LIKE ?")
		args = append(args, "%"+rsql.EscapeLike(q)+"%")
	}
	return strings.Join(parts, " OR "), args
}
