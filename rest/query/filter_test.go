package query

import (
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"

	"code.zhenbei.tech/unilibs/rest/rsql"
)

// 用户列表 spec：覆盖单列各类型 + Compute 伪字段。
func userSpec() *ListSpec {
	return &ListSpec{
		Fields: map[string]rsql.FieldSpec{
			"name":         {Column: "name", Kind: rsql.KindString, Ops: []string{"eq", "ne", "contains"}},
			"phone_number": {Column: "phone_number", Kind: rsql.KindString, Ops: []string{"eq"}},
			"status":       {Column: "status", Kind: rsql.KindString, Ops: []string{"eq", "ne", "in", "out"}},
			"created_at":   {Column: "created_at", Kind: rsql.KindTime, Ops: []string{"gt", "ge", "lt", "le"}},
			"price":        {Column: "price_cents", Kind: rsql.KindNumber, Ops: []string{"gt", "le"}},
			"active":       {Column: "is_active", Kind: rsql.KindBool, Ops: []string{"eq"}},
			"type": {Ops: []string{"eq", "in", "ne", "out"}, Compute: func(op string, vals []string) (string, []any, error) {
				var ors []string
				var args []any
				for _, v := range vals {
					switch v {
					case "teacher":
						ors = append(ors, "is_teacher = ?")
						args = append(args, true)
					case "assistant":
						ors = append(ors, "is_assistant = ?")
						args = append(args, true)
					case "student":
						ors = append(ors, "(is_teacher = ? AND is_assistant = ?)")
						args = append(args, false, false)
					default:
						return "", nil, fmt.Errorf("invalid type value: %s", v)
					}
				}
				inner := strings.Join(ors, " OR ")
				if op == "ne" || op == "out" {
					return "NOT (" + inner + ")", args, nil
				}
				if len(ors) == 1 {
					return ors[0], args, nil
				}
				return "(" + inner + ")", args, nil
			}},
		},
		Search:      []string{"name", "phone_number"},
		Sortable:    map[string]string{"created_at": "created_at", "name": "name", "id": "id"},
		DefaultSort: "-id",
	}
}

func mustParse(t *testing.T, spec *ListSpec, rawQuery string) *Compiled {
	t.Helper()
	c, err := ParseQuery(rsql.ParseRawQuery(rawQuery), spec)
	if err != nil {
		t.Fatalf("ParseQuery(%q) unexpected error: %v", rawQuery, err)
	}
	return c
}

func wantErrMsg(t *testing.T, spec *ListSpec, rawQuery, msg string) {
	t.Helper()
	_, err := ParseQuery(rsql.ParseRawQuery(rawQuery), spec)
	if err == nil {
		t.Fatalf("ParseQuery(%q): want error %q, got nil", rawQuery, msg)
	}
	if err.Error() != msg {
		t.Fatalf("ParseQuery(%q): want error %q, got %q", rawQuery, msg, err.Error())
	}
}

func TestParseQueryBasics(t *testing.T) {
	c := mustParse(t, userSpec(), "filter=status==active&sort=-created_at&x=1")
	if c.Where != "status = ?" || len(c.Args) != 1 || c.Args[0] != "active" {
		t.Fatalf("eq: %q %v", c.Where, c.Args)
	}
	if c.Order != "created_at DESC" {
		t.Fatalf("sort: %q", c.Order)
	}

	c = mustParse(t, userSpec(), "filter=type=in=(teacher,student)")
	if c.Where != "(is_teacher = ? OR (is_teacher = ? AND is_assistant = ?))" {
		t.Fatalf("in+compute: %q", c.Where)
	}

	c = mustParse(t, userSpec(), "filter=created_at=ge=2026-08-01T00:00:00;created_at=lt=2026-09-01")
	want := "created_at >= ? AND created_at < ?"
	if c.Where != want {
		t.Fatalf("time range: %q", c.Where)
	}
	t0 := c.Args[0].(time.Time)
	if t0.Year() != 2026 || t0.Month() != 8 {
		t.Fatalf("time arg: %v", c.Args[0])
	}

	c = mustParse(t, userSpec(), "filter=name==*张*")
	if c.Where != "name LIKE ?" || c.Args[0].(string) != "%张%" {
		t.Fatalf("contains: %q %v", c.Where, c.Args)
	}

	// LIKE 通配符转义（% 在 URL 里须编码为 %25）
	c = mustParse(t, userSpec(), "filter=name==*a_b%25c*")
	if c.Args[0].(string) != "%a\\_b\\%c%" {
		t.Fatalf("escape: %q", c.Args[0])
	}

	// 括号分组（AND 套 OR，全量文法；跨字段/分组 OR 合法——语料 parens-group-and 口径）
	c = mustParse(t, userSpec(), "filter=status==on_sale;(status==off_sale,status==draft)")
	if c.Where != "status = ? AND (status = ? OR status = ?)" || len(c.Args) != 3 {
		t.Fatalf("group: %q %v", c.Where, c.Args)
	}

	// == 与显式 =in= 的同字段 OR 组（顶层 OR 叶子不加括号）
	c = mustParse(t, userSpec(), "filter=status==a,status=in=(b,c)")
	if c.Where != "status = ? OR status IN (?,?)" || len(c.Args) != 3 {
		t.Fatalf("mixed or: %q %v", c.Where, c.Args)
	}

	// 跨字段 OR（顶层；叶子不包括号，组合节点作为 AND/OR 子节点时才包）
	c = mustParse(t, userSpec(), "filter=(status==a,name==b)")
	if c.Where != "status = ? OR name = ?" {
		t.Fatalf("cross-field or: %q", c.Where)
	}

	c = mustParse(t, userSpec(), "filter=price=le=500;price=gt=100")
	if c.Where != "price_cents <= ? AND price_cents > ?" {
		t.Fatalf("number: %q", c.Where)
	}

	c = mustParse(t, userSpec(), "filter=active==true")
	if c.Args[0] != true {
		t.Fatalf("bool: %v", c.Args[0])
	}

	c = mustParse(t, userSpec(), "filter=status=out=(a,b)")
	if c.Where != "status NOT IN (?,?)" {
		t.Fatalf("out: %q", c.Where)
	}

	// q 与 filter 组合：先搜索后过滤
	c = mustParse(t, userSpec(), "q=张三&filter=status==active")
	if c.Where != "(name LIKE ? OR phone_number LIKE ?) AND (status = ?)" {
		t.Fatalf("q+filter: %q %v", c.Where, c.Args)
	}
	if len(c.Args) != 3 {
		t.Fatalf("q+filter args: %v", c.Args)
	}

	// 仅 q
	c = mustParse(t, userSpec(), "q=50%25_off")
	if c.Where != "(name LIKE ? OR phone_number LIKE ?)" || c.Args[0].(string) != "%50\\%\\_off%" {
		t.Fatalf("q only: %q %v", c.Where, c.Args)
	}
}

func TestParseQueryDefaults(t *testing.T) {
	// 空参数：无条件 + 默认排序（DefaultSort 为 selector 语法，经 Sortable 映射）
	c := mustParse(t, userSpec(), "")
	if c.Where != "" || len(c.Args) != 0 || c.Order != "id DESC" {
		t.Fatalf("empty: %q %v %q", c.Where, c.Args, c.Order)
	}
	// 空白 filter 视为未传（标准 §四.2）
	c = mustParse(t, userSpec(), "filter=%20&q=%20")
	if c.Where != "" {
		t.Fatalf("blank filter: %q", c.Where)
	}
	// sort 多字段
	c = mustParse(t, userSpec(), "sort=created_at,-name")
	if c.Order != "created_at ASC, name DESC" {
		t.Fatalf("multi sort: %q", c.Order)
	}
}

func TestParseQueryErrors(t *testing.T) {
	cases := []struct{ q, why string }{
		{"filter=unknown==x", "未知 selector"},
		{"filter=status=gt=x", "枚举字段禁比较符"},
		{"filter=status==", "缺字面量"},
		{"filter==x", "缺 selector"},
		{"filter=status~x", "未知 operator"},
		{"filter=(status==a", "括号不配对"},
		{"filter=status==a)", "多余右括号"},
		{"filter=price=le=abc", "数值字面量非法"},
		{"filter=created_at=ge=昨天", "时间字面量非法"},
		{"filter=active==yes", "布尔字面量非法"},
		{"filter=type==alien", "Compute 字段非法值"},
		{"filter=status=in=a", "in 缺括号"},
		{"sort=bogus", "排序 selector 未白名单"},
		{"sort=,", "空 sort 字段"},
	}
	for _, tc := range cases {
		if _, err := ParseQuery(rsql.ParseRawQuery(tc.q), userSpec()); err == nil {
			t.Fatalf("%s (%q): want error, got nil", tc.why, tc.q)
		}
	}
	// 前缀通配不支持：非 ==*x* 全包裹形态一律语法 400（语料定标）
	wantErrMsg(t, userSpec(), "filter=name==*张", "Invalid RSQL filter syntax")
	wantErrMsg(t, userSpec(), "filter=unknown==x", "unknown filter selector: unknown")
	wantErrMsg(t, userSpec(), "sort=bogus", "Unknown sort field: bogus")
}

func TestParseQueryGuardrails(t *testing.T) {
	// 长度护栏
	f := "status==a"
	for len(f) < 4200 {
		f += ";status==a"
	}
	if _, err := ParseQuery(rsql.ParseRawQuery("filter="+f), userSpec()); err != rsql.ErrFilterComplex {
		t.Fatalf("want ErrFilterComplex, got %v", err)
	}

	// 节点护栏：>100 个约束
	many := "filter=status==a"
	for i := 0; i < 101; i++ {
		many += ";status==a"
	}
	if _, err := ParseQuery(rsql.ParseRawQuery(many), userSpec()); err != rsql.ErrFilterComplex {
		t.Fatalf("want node-limit error, got %v", err)
	}

	// 深度护栏：>8 层括号
	deep := "filter="
	for i := 0; i < 9; i++ {
		deep += "("
	}
	deep += "status==a"
	for i := 0; i < 9; i++ {
		deep += ")"
	}
	if _, err := ParseQuery(rsql.ParseRawQuery(deep), userSpec()); err == nil {
		t.Fatal("want depth-limit error")
	}

	// 恰好 8 层应通过
	ok8 := "filter="
	for i := 0; i < 8; i++ {
		ok8 += "("
	}
	ok8 += "status==a"
	for i := 0; i < 8; i++ {
		ok8 += ")"
	}
	mustParse(t, userSpec(), ok8)
}

func TestParseQuerySpecErrors(t *testing.T) {
	// DefaultSort 缺失 / SQL 片段形态 → spec 配置错误（IsSpecError，500 语义）
	spec := userSpec()
	spec.DefaultSort = ""
	_, err := ParseQuery(url.Values{}, spec)
	if !IsSpecError(err) || !strings.Contains(err.Error(), "DefaultSort is required") {
		t.Fatalf("missing DefaultSort: %v", err)
	}
	spec.DefaultSort = "id DESC" // SQL 片段（正本方言是 selector 语法）
	_, err = ParseQuery(url.Values{}, spec)
	if !IsSpecError(err) {
		t.Fatalf("sql-fragment DefaultSort should be spec error: %v", err)
	}
}
