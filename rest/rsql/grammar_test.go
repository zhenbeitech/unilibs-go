package rsql

import (
	"encoding/json"
	"io"
	"os"
	"strings"
	"testing"
	"time"
)

// 骨架子集方言 fail-closed（Kotlin 正本口径，文案逐字对齐）：跨字段 OR / OR 内
// 排除极性 / OR 内嵌套组 / OR 内通配一律拒绝。注意这只约束 ParseFilter——
// ParseTree 全量文法（跨字段/分组 OR 合法，语料 parens-group-and 等 341 例全过）。

func TestParseFilterDialectFailClosed(t *testing.T) {
	cases := []struct{ filter, msg string }{
		{"a==1,b==2", "Cross-field OR is not supported; use =in= for multi-value fields"},
		{"s==a,(b==1;c==2)", "OR groups must be flat same-field value unions; use =in= for multi-value fields"},
		{"s==a,s!=b", "OR is only supported over ==/=in= of one field; use =in= for multi-value fields, got: !="},
		{"s=out=(a),s==b", "OR is only supported over ==/=in= of one field; use =in= for multi-value fields, got: =out="},
		{"name==*张*,name==b", "Wildcard contains is not supported inside OR groups: name==*value*"},
	}
	for _, tc := range cases {
		err := ParseFilter(tc.filter, func(string, string, []string) error { return nil })
		if err == nil || err.Error() != tc.msg {
			t.Fatalf("%s: want %q, got %v", tc.filter, tc.msg, err)
		}
	}
}

// ---- 字面量词法：引号形态（与 Kotlin 三方 rsql-parser 对齐，语料未覆盖）+ 数值/时间口径 ----

func TestQuotedLiterals(t *testing.T) {
	fields := corpusFields(t)
	// 双引号包裹的含语法字符值：语义 = 精确等值，引号剥离
	tr, err := ParseTree(`name=="a;b"`, fields)
	if err != nil {
		t.Fatalf("quoted semicolon: %v", err)
	}
	w, args, err := tr.SQL()
	if err != nil || w != "name = ?" || args[0] != "a;b" {
		t.Fatalf("quoted semicolon: %q %v %v", w, args, err)
	}
	// in 列表内混排裸值/引号值；单引号同权
	tr, err = ParseTree(`status=in=(a,'b,c')`, fields)
	if err != nil {
		t.Fatalf("quoted in-list: %v", err)
	}
	_, args, err = tr.SQL()
	if err != nil || len(args) != 2 || args[1] != "b,c" {
		t.Fatalf("quoted in-list args: %v %v", args, err)
	}
	// 引号内转义：\" → "，\\ → \
	tr, err = ParseTree(`name=="say \"hi\" \\"`, fields)
	if err != nil {
		t.Fatalf("quoted escape: %v", err)
	}
	_, args, _ = tr.SQL()
	if args[0] != `say "hi" \` {
		t.Fatalf("quoted escape value: %q", args[0])
	}
	// 引号包裹的 contains 通配（剥引号后按 ==*x* 归一）
	if _, err := ParseTree(`name=="*li*"`, fields); err != nil {
		t.Fatalf("quoted contains: %v", err)
	}
	// 未闭合引号 / 空引号 → 语法 400
	for _, bad := range []string{`name=="a`, `name==''`, `name==""`, `status=in=("a",)`} {
		if _, err := ParseTree(bad, fields); err == nil || err.Error() != "Invalid RSQL filter syntax" {
			t.Fatalf("%s: want syntax 400, got %v", bad, err)
		}
	}
	// 骨架回调拿到的同样是剥引号后的值
	var got []string
	err = ParseFilter(`name=="a,b"`, func(sel, op string, args []string) error {
		got = append(got, sel+" "+op+" "+strings.Join(args, "|"))
		return nil
	})
	if err != nil || len(got) != 1 || got[0] != "name == a,b" {
		t.Fatalf("skeleton quoted: %v %v", got, err)
	}
}

func TestNumberLiteralRejectsNonDecimal(t *testing.T) {
	fields := corpusFields(t)
	// NaN/Inf 词面与十六进制浮点是 ParseFloat 的合法输入、不是 wire 词汇
	for _, bad := range []string{"price==NaN", "price==Inf", "price==-inf", "price==0x1p-2", "price==1e999"} {
		_, err := ParseTree(bad, fields)
		if err == nil || !strings.Contains(err.Error(), "invalid number literal") {
			t.Fatalf("%s: want invalid number literal, got %v", bad, err)
		}
	}
	// 十进制家族全形态照常通过
	for _, okLit := range []string{"price==500", "price==-1.5", "price==+3", "price==1e-4", "price==.5"} {
		if _, err := ParseTree(okLit, fields); err != nil {
			t.Fatalf("%s: want accept, got %v", okLit, err)
		}
	}
}

func TestTimeLiteralLocalTimezone(t *testing.T) {
	fields := corpusFields(t)
	tr, err := ParseTree("created_at=ge=2026-08-01", fields)
	if err != nil {
		t.Fatal(err)
	}
	_, args, err := tr.SQL()
	if err != nil {
		t.Fatal(err)
	}
	tv := args[0].(time.Time)
	if tv.Location() != time.Local || tv.Year() != 2026 || tv.Month() != 8 || tv.Hour() != 0 {
		t.Fatalf("naive time literal must parse in server-local tz, got %v (%v)", tv, tv.Location())
	}
	// RFC3339 带偏移字面量保留原时区
	tr, _ = ParseTree("created_at=ge=2026-08-01T00:00:00+08:00", fields)
	_, args, _ = tr.SQL()
	if _, off := args[0].(time.Time).Zone(); off != 8*3600 {
		t.Fatalf("offset literal must keep its zone, got %v", args[0])
	}
}

// ---- 骨架入口（Kotlin RsqlFilters.parse 的 Go 形态）----

func TestParseFilterSkeleton(t *testing.T) {
	collect := func(filter string) ([]string, error) {
		var got []string
		err := ParseFilter(filter, func(sel, op string, args []string) error {
			got = append(got, sel+" "+op+" "+strings.Join(args, "|"))
			return nil
		})
		return got, err
	}

	// 无白名单：任意 selector/算子放行；顶层 AND 按序；通配原始字面量透传
	got, err := collect("status==active;price=le=500;name==*li*")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"status == active", "price =le= 500", "name == *li*"}
	if len(got) != 3 || got[0] != want[0] || got[1] != want[1] || got[2] != want[2] {
		t.Fatalf("skeleton = %v", got)
	}

	// 同字段 OR 归约为一次 =in=（含显式 =in= 混组；注意 ; 优先级高于 ,，OR 组须括号）
	got, err = collect("(status==a,status==b);type=in=(x,y)")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0] != "status =in= a|b" || got[1] != "type =in= x|y" {
		t.Fatalf("or-reduce = %v", got)
	}

	// 空白不回调
	if got, err := collect("   "); err != nil || got != nil {
		t.Fatalf("blank = %v err=%v", got, err)
	}

	// Visitor 错误透传
	if err := ParseFilter("a==1", func(string, string, []string) error { return io.EOF }); err != io.EOF {
		t.Fatalf("visitor error passthrough: %v", err)
	}

	// 方言拒绝与护栏与全量文法同源
	if err := ParseFilter("(a==1,b==2)", nil); err == nil ||
		err.Error() != "Cross-field OR is not supported; use =in= for multi-value fields" {
		t.Fatalf("cross-field OR: %v", err)
	}
	if err := ParseFilter("a==", nil); err != ErrFilterSyntax {
		t.Fatalf("syntax: %v", err)
	}
}

// ---- 语料定标三口径：通配仅 ==*x*、contains 白名单在归一后、节点护栏只数叶子 ----

func TestWildcardOnlyContainsForm(t *testing.T) {
	fields := corpusFields(t)
	// 全包裹 contains 合法
	if _, err := ParseTree("name==*li*", fields); err != nil {
		t.Fatalf("full-wrap contains should pass: %v", err)
	}
	// 前缀/后缀/内嵌/空芯通配一律 syntax 400（空芯 ** 为语料 rev2 定标）
	for _, bad := range []string{"name==li*", "name==*li", "name==*l*i*", "name==**", "price=gt=*10*"} {
		if _, err := ParseTree(bad, fields); err == nil || err.Error() != "Invalid RSQL filter syntax" {
			t.Fatalf("%s: want syntax 400, got %v", bad, err)
		}
	}
	// contains 归一后再过算子白名单：数值字段通配 → 白名单 400
	_, err := ParseTree("price==*10*", fields)
	if err == nil || !strings.Contains(err.Error(), "not allowed") {
		t.Fatalf("price==*10*: want operator-not-allowed 400, got %v", err)
	}
}

func TestNodeCountCountsLeavesOnly(t *testing.T) {
	fields := corpusFields(t)
	hundred := strings.TrimSuffix(strings.Repeat("name==a;", 100), ";") // 100 叶子
	if _, err := ParseTree(hundred, fields); err != nil {
		t.Fatalf("100 leaves should pass: %v", err)
	}
	hundredOne := hundred + ";status==b" // 101 叶子
	_, err := ParseTree(hundredOne, fields)
	if err == nil || err.Error() != "filter is too complex" {
		t.Fatalf("101 leaves: want too complex, got %v", err)
	}
	// 组合节点不计入：AND 分组嵌套不占节点数（100 叶 + 99 组合节点同样通过）
	grouped := "(" + strings.TrimSuffix(strings.Repeat("name==a;", 99), ";") + ");name==b"
	if _, err := ParseTree(grouped, fields); err != nil {
		t.Fatalf("100 leaves across AND groups should pass: %v", err)
	}
}

// ---- RSQL 一致性语料（unilibs-docs 正本 vendor 副本；语料即标准，禁本地改编）----

type corpusField struct {
	Kind string   `json:"kind"`
	Ops  []string `json:"ops"`
}

type corpusCase struct {
	Name     string `json:"name"`
	Input    string `json:"input"`
	Expect   string `json:"expect"`
	ErrorMsg string `json:"errorMessage"`
}

// corpusFields 从语料 fields 段装配白名单 map（按 JSON 原始 kind 严格映射，
// 与 TS runner 一致；wire 符号 → 归一算子码即 knownOps）。
func corpusFields(t *testing.T) map[string]FieldSpec {
	t.Helper()
	b, err := os.ReadFile("testdata/rsql_conformance.json")
	if err != nil {
		t.Fatal(err)
	}
	var corpus struct {
		Fields map[string]corpusField `json:"fields"`
	}
	if err := json.Unmarshal(b, &corpus); err != nil {
		t.Fatal(err)
	}
	fields := map[string]FieldSpec{}
	for sel, f := range corpus.Fields {
		kind := KindString
		switch f.Kind {
		case "number":
			kind = KindNumber
		case "time":
			kind = KindTime
		case "bool":
			kind = KindBool
		}
		ops := make([]string, 0, len(f.Ops)+1)
		for _, op := range f.Ops {
			ops = append(ops, knownOps[op])
		}
		if f.Kind == "string" && containsOp(ops, "eq") {
			ops = append(ops, "contains") // ==*x* 归一后仍须过白名单
		}
		fields[sel] = FieldSpec{Column: sel, Kind: kind, Ops: ops}
	}
	return fields
}

// parseAndCompile 是姊妹包 query ParseQuery 的 filter 半边（ParseTree → SQL）：
// 语料只驱动文法与编译，不掺 sort/搜索。
func parseAndCompile(raw string, fields map[string]FieldSpec) error {
	tree, err := ParseTree(raw, fields)
	if err != nil {
		return err
	}
	_, _, err = tree.SQL()
	return err
}

func TestRsqlConformanceCorpus(t *testing.T) {
	fields := corpusFields(t)
	b, err := os.ReadFile("testdata/rsql_conformance.json")
	if err != nil {
		t.Fatal(err)
	}
	var corpus struct {
		Cases []corpusCase `json:"cases"`
	}
	if err := json.Unmarshal(b, &corpus); err != nil {
		t.Fatal(err)
	}
	for _, c := range corpus.Cases {
		if c.Expect == "unset" {
			continue // 空白视为未传：ParseQuery 约定，另由姊妹包 query 的用例覆盖
		}
		t.Run(c.Name, func(t *testing.T) {
			err := parseAndCompile(c.Input, fields)
			if c.Expect == "accept" {
				if err != nil {
					t.Fatalf("want accept, got %v", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("want reject (%s), got accept", c.Name)
			}
			if c.ErrorMsg != "" && err.Error() != c.ErrorMsg {
				t.Fatalf("want verbatim %q, got %q", c.ErrorMsg, err.Error())
			}
		})
	}
}
