package query

import (
	"net/url"
	"strings"
	"testing"
	"time"

	"code.zhenbei.tech/unilibs/rest/rsql"
)

// 内存 spec：单列各类型；selector 即 get 取值键。
func memSpec() *ListSpec {
	return &ListSpec{
		Fields: map[string]rsql.FieldSpec{
			"name":       {Column: "name", Kind: rsql.KindString, Ops: []string{"eq", "ne", "in", "out", "contains"}},
			"status":     {Column: "status", Kind: rsql.KindString, Ops: []string{"eq", "ne", "in", "out"}},
			"price":      {Column: "price", Kind: rsql.KindNumber, Ops: []string{"eq", "gt", "ge", "lt", "le"}},
			"active":     {Column: "is_active", Kind: rsql.KindBool, Ops: []string{"eq", "ne"}},
			"created_at": {Column: "created_at", Kind: rsql.KindTime, Ops: []string{"gt", "ge", "lt", "le"}},
		},
		Search:      []string{"name", "status"},
		Sortable:    map[string]string{"name": "name", "price": "price", "created_at": "created_at"},
		DefaultSort: "name",
	}
}

func rec(fields map[string]any) func(string) any {
	return func(sel string) any { return fields[sel] }
}

func mustMem(t *testing.T, spec *ListSpec, rawQuery string) *MemoryQuery {
	t.Helper()
	q, err := ParseMemoryQuery(rsql.ParseRawQuery(rawQuery), spec)
	if err != nil {
		t.Fatalf("ParseMemoryQuery(%q) unexpected error: %v", rawQuery, err)
	}
	return q
}

func TestParseMemoryQueryFilter(t *testing.T) {
	spec := memSpec()
	kept := func(rawQuery string, fields map[string]any) bool {
		t.Helper()
		return mustMem(t, spec, rawQuery).Accepts(rec(fields))
	}

	if !kept("filter=status==active", map[string]any{"status": "active"}) {
		t.Fatal("eq should match")
	}
	if kept("filter=status==active", map[string]any{"status": "ACTIVE"}) {
		t.Fatal("eq 精确匹配应区分大小写")
	}
	if !kept("filter=status!=active", map[string]any{"status": "draft"}) {
		t.Fatal("ne should match")
	}
	if !kept("filter=name==*LI*", map[string]any{"name": "Alice"}) {
		t.Fatal("contains 应不区分大小写")
	}
	if kept("filter=name==*li*", map[string]any{"name": "Bob"}) {
		t.Fatal("contains should not match")
	}
	if !kept("filter=status=in=(a,b)", map[string]any{"status": "b"}) {
		t.Fatal("in should match")
	}
	if !kept("filter=status=out=(a,b)", map[string]any{"status": "c"}) {
		t.Fatal("out should match")
	}
	// AND / 分组（同字段 OR 已归约为 in）与 SQL 路径同构
	if !kept("filter=status==a;price=le=500", map[string]any{"status": "a", "price": 499}) {
		t.Fatal("and should match")
	}
	if kept("filter=status==a;price=le=500", map[string]any{"status": "a", "price": 501}) {
		t.Fatal("and should not match")
	}
	if !kept("filter=(status==a,status==b);price=gt=100",
		map[string]any{"status": "b", "price": 101}) {
		t.Fatal("group or should match")
	}
	// 跨字段 OR 合法（全量文法）：任一命中即真
	if !kept("filter=(status==a,name==b)", map[string]any{"status": "a", "name": "z"}) {
		t.Fatal("cross-field or should match when either side hits")
	}
	if kept("filter=(status==a,name==b)", map[string]any{"status": "x", "name": "z"}) {
		t.Fatal("cross-field or should not match when neither side hits")
	}

	// 数值：记录侧 int/float64/字符串承载均可比
	if !kept("filter=price=gt=100", map[string]any{"price": 100.5}) {
		t.Fatal("number float compare")
	}
	if !kept("filter=price=le=200", map[string]any{"price": "199"}) {
		t.Fatal("number string-typed record")
	}
	// 布尔
	if !kept("filter=active==true", map[string]any{"active": true}) {
		t.Fatal("bool eq")
	}
	if kept("filter=active==true", map[string]any{"active": false}) {
		t.Fatal("bool eq should not match")
	}
	// 时间：time.Time 与字符串承载均可比（ISO-8601）
	if !kept("filter=created_at=ge=2026-08-01;created_at=lt=2026-09-01",
		map[string]any{"created_at": time.Date(2026, 8, 15, 0, 0, 0, 0, time.UTC)}) {
		t.Fatal("time range time.Time")
	}
	if !kept("filter=created_at=ge=2026-08-01",
		map[string]any{"created_at": "2026-08-15T10:00:00"}) {
		t.Fatal("time string-typed record")
	}

	// 缺值（nil）不命中任何条件——含 ne（对齐 SQL NULL 口径）
	for _, q := range []string{
		"filter=status==a", "filter=status!=a", "filter=status=in=(a)", "filter=name==*a*",
	} {
		if kept(q, map[string]any{}) {
			t.Fatalf("nil 值不应命中: %s", q)
		}
	}
	// 类型不符不命中（不报错）
	if kept("filter=price=gt=100", map[string]any{"price": "abc"}) {
		t.Fatal("unparseable number should not match")
	}
}

func TestParseMemoryQuerySearch(t *testing.T) {
	spec := memSpec()
	// q 命中任一 Search selector（不区分大小写）
	if !mustMem(t, spec, "q=ALI").Accepts(rec(map[string]any{"name": "alice"})) {
		t.Fatal("q should hit name case-insensitively")
	}
	if !mustMem(t, spec, "q=draft").Accepts(rec(map[string]any{"status": "draft"})) {
		t.Fatal("q should hit status")
	}
	if mustMem(t, spec, "q=zzz").Accepts(rec(map[string]any{"name": "alice"})) {
		t.Fatal("q miss should reject")
	}
	// q 与 filter 正交叠加（Accepts = 先搜索后过滤）
	if !mustMem(t, spec, "q=ali&filter=status==active").
		Accepts(rec(map[string]any{"name": "alice", "status": "active"})) {
		t.Fatal("q+filter both hit")
	}
	if mustMem(t, spec, "q=ali&filter=status==active").
		Accepts(rec(map[string]any{"name": "alice", "status": "draft"})) {
		t.Fatal("filter miss should reject despite q hit")
	}
	// spec 未声明 Search：q 静默忽略（与 ParseQuery 口径一致）
	noSearch := memSpec()
	noSearch.Search = nil
	if !mustMem(t, noSearch, "q=zzz").Accepts(rec(map[string]any{"name": "alice"})) {
		t.Fatal("q without spec.Search should be ignored")
	}
}

func TestParseMemoryQuerySort(t *testing.T) {
	spec := memSpec()
	// 默认排序来自 DefaultSort（selector 语法）
	if got := mustMem(t, spec, "").Sort; len(got) != 1 || got[0] != (SortSpec{Selector: "name"}) {
		t.Fatalf("default sort: %+v", got)
	}
	// sort 参数覆盖默认，支持 - 降序与多键
	got := mustMem(t, spec, "sort=-price,name").Sort
	if len(got) != 2 || got[0] != (SortSpec{Selector: "price", Desc: true}) || got[1] != (SortSpec{Selector: "name"}) {
		t.Fatalf("sort param: %+v", got)
	}
	// DefaultSort 是 SQL 片段形态 → spec 配置错误（IsSpecError，500 语义）
	bad := memSpec()
	bad.DefaultSort = "id DESC"
	_, err := ParseMemoryQuery(url.Values{}, bad)
	if err == nil || !IsSpecError(err) {
		t.Fatalf("sql-form DefaultSort should be spec error: %v", err)
	}
	// DefaultSort 缺失 → 与 ParseQuery 同款必填报错
	bad.DefaultSort = ""
	if _, err := ParseMemoryQuery(url.Values{}, bad); err == nil || !IsSpecError(err) ||
		!strings.Contains(err.Error(), "DefaultSort is required") {
		t.Fatalf("missing DefaultSort: %v", err)
	}
}

func TestParseMemoryQueryErrors(t *testing.T) {
	spec := memSpec()
	for _, q := range []string{
		"filter=unknown==x",   // 未知 selector
		"filter=price==*10*",  // 白名单：数值字段无 contains
		"filter=status==",     // 缺字面量
		"filter=status~x",     // 未知算子
		"filter=(status==a",   // 括号不配对
		"filter=price=gt=abc", // 坏数值字面量（解析期即 400）
		"filter=active==yes",  // 坏布尔字面量
		"filter=status=in=a",  // in 缺括号
		"sort=bogus",          // 排序 selector 未白名单
		"sort=,",              // 空 sort 字段
	} {
		if _, err := ParseMemoryQuery(rsql.ParseRawQuery(q), spec); err == nil {
			t.Fatalf("%q: want error, got nil", q)
		}
	}
	// Compute 字段不支持内存过滤
	cs := memSpec()
	cs.Fields["type"] = rsql.FieldSpec{Ops: []string{"eq"}, Compute: func(string, []string) (string, []any, error) {
		return "1=1", nil, nil
	}}
	if _, err := ParseMemoryQuery(url.Values{"filter": {"type==teacher"}}, cs); err == nil ||
		!strings.Contains(err.Error(), "does not support memory filtering") {
		t.Fatalf("compute field: %v", err)
	}
	// 长度护栏与 SQL 路径同源
	long := "name==a"
	for len(long) < 4200 {
		long += ";name==a"
	}
	if _, err := ParseMemoryQuery(url.Values{"filter": {long}}, spec); err != rsql.ErrFilterComplex {
		t.Fatal("want length-limit error")
	}
	// 空白视为未传
	if m := mustMem(t, spec, "filter=%20&q=%20"); m.Match != nil || m.Search != nil {
		t.Fatal("blank filter/q should be treated as unset")
	}
}

func TestSortMemory(t *testing.T) {
	type row struct {
		name  string
		price any
	}
	value := func(r row, sel string) any {
		switch sel {
		case "name":
			return r.name
		case "price":
			return r.price
		}
		return nil
	}
	rows := []row{{"b", 2}, {"a", nil}, {"c", 1}}

	// 单键升序；nil 恒排末尾
	SortMemory(rows, []SortSpec{{Selector: "name"}}, value)
	if rows[0].name != "a" || rows[1].name != "b" || rows[2].name != "c" {
		t.Fatalf("name asc: %+v", rows)
	}

	// 数值键降序：nil 仍末尾
	SortMemory(rows, []SortSpec{{Selector: "price", Desc: true}}, value)
	if rows[0].price != 2 || rows[1].price != 1 || rows[2].price != nil {
		t.Fatalf("price desc nil-last: %+v", rows)
	}

	// 字符串数字不猜数值："10" 按字符串序排在 "9" 前
	srows := []row{{"9", nil}, {"10", nil}}
	SortMemory(srows, []SortSpec{{Selector: "name"}}, value)
	if srows[0].name != "10" {
		t.Fatalf("string sort should be lexicographic: %+v", srows)
	}

	// 多键 + 稳定性：第二键相等时保持原相对次序
	mrows := []row{{"a", 1}, {"b", 1}, {"c", 2}}
	SortMemory(mrows, []SortSpec{{Selector: "price"}, {Selector: "name", Desc: true}}, value)
	if mrows[0].name != "b" || mrows[1].name != "a" || mrows[2].name != "c" {
		t.Fatalf("multi-key stable: %+v", mrows)
	}
}
