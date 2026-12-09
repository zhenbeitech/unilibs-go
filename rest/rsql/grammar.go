// RSQL 文法引擎（REST 标准 §四.2；Kotlin RsqlFilters 的 Go 形态，承担 Kotlin
// 家族里三方 rsql-parser 库的层）。filter 是 RSQL 子集：== != =in= =out= =gt=
// =ge= =lt= =le=、==*x* 模糊包含、AND(;)、OR(,) 与括号分组（全量布尔树文法，
// 语料 341 例全过——jOOQ/Go/TS 引擎口径；跨字段/分组 OR 合法）；字面量支持
// 双/单引号包裹（值含 ; , ( ) 时必须加引号，反斜杠转义包裹引号与自身——与
// Kotlin 家族三方 rsql-parser 对齐的词法面，语料未覆盖、由本地用例锁口径）。ParseFilter
// 另提供 Kotlin unilibs-query 同构的 fail-closed 骨架子集（顶层 AND + 同字段
// OR 归约为一次 =in=，跨字段 OR 等一律拒绝，文案逐字对齐），供手写 adapter 直用。
// 护栏：长度 ≤4096、比较叶 ≤100（组合节点不计）、括号深度 ≤8，超限 → 400。
// selector/operator 白名单由 fields 声明（nil = 骨架模式不校验，由 Visitor
// 自理）；编译产物全部参数化，字段名永不拼接进 SQL。
//
// 分层：文法与 AST 在本文件；AST → SQL 片段在 compile.go；AST → 内存谓词在
// predicate.go；字段描述符（FieldSpec/FieldKind）在 field.go。声明式组装
// （ListSpec/ParseQuery/ParseMemoryQuery）在姊妹子包 query。

package rsql

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
)

// ErrFilterSyntax 是 RSQL 语法错误（400 语义；文案与 Kotlin 正本逐字对齐）。
var ErrFilterSyntax = errors.New("Invalid RSQL filter syntax")

// ErrFilterComplex 是复杂度护栏超限（400 语义）。
var ErrFilterComplex = errors.New("filter is too complex")

const (
	filterMaxLen   = 4096
	filterMaxNodes = 100
	filterMaxDepth = 8
)

// ParseRawQuery 宽松解析 RawQuery。与 url.ParseQuery 的差别：不把 ';'
// 当非法分隔符（RSQL filter 的 AND 运算符，客户端通常以原始字符发送，
// 而 net/url 会整对丢弃），空值/无法转义的键值对跳过。
func ParseRawQuery(rawQuery string) url.Values {
	m := url.Values{}
	if rawQuery == "" {
		return m
	}
	for _, pair := range strings.Split(rawQuery, "&") {
		if pair == "" {
			continue
		}
		k, v, _ := strings.Cut(pair, "=")
		key, errK := url.QueryUnescape(k)
		val, errV := url.QueryUnescape(v)
		if errK != nil || errV != nil || key == "" {
			continue
		}
		m.Add(key, val)
	}
	return m
}

// FilterVisitor 是每个比较约束的回调（Kotlin RsqlFilters.Visitor）：
// selector + 原始算子符号（"==" / "!=" / "=in=" / "=out=" / "=gt=" …）+ 参数列表。
// 顶层 AND 语义：OR 已按方言归约为 =in=，回调按序即 AND。
type FilterVisitor func(selector, op string, args []string) error

// ParseFilter 是骨架入口（Kotlin RsqlFilters.parse 逐字同构）：filter 空白不回调
// （不过滤）；语法错/超限/方言拒绝 → 错误（恒 400 语义）。白名单校验由 Visitor 自理。
// 方言 = Kotlin unilibs-query 的 iam 子集（fail-closed）：顶层 AND 语义，OR 仅
// 「同 selector + 包含极性(==/=in=)」扁平值并组并无损归约为一次 =in= 回调；
// 跨字段 OR / OR 内排除极性 / OR 内嵌套组 / OR 内通配一律拒绝（文案与 Kotlin
// 正本逐字对齐）。全量布尔树文法（跨字段/分组 OR 合法）走姊妹包 query 的
// ParseQuery/ParseMemoryQuery。
func ParseFilter(filter string, visit FilterVisitor) error {
	if strings.TrimSpace(filter) == "" {
		return nil // 空白视为未传（不回调）
	}
	if len(filter) > filterMaxLen {
		return ErrFilterComplex
	}
	p := &parser{src: filter}
	root, err := p.parseOr(0)
	if err != nil {
		return err
	}
	if p.pos < len(p.src) {
		return ErrFilterSyntax
	}
	root, err = reduceOrGroups(root)
	if err != nil {
		return err
	}
	return walkAnd(root, visit)
}

// walkAnd 扁平化顶层 AND 语义树（归约后 Or 已成叶），按序回调；字面量给原始
// 形态（contains 的 *li* 未剥壳，与 Kotlin Visitor 同口径，containsValue 语义
// 由 Visitor 自理）。
func walkAnd(n Tree, visit FilterVisitor) error {
	switch n.kind {
	case nodeLeaf:
		return visit(n.leaf.selector, n.leaf.sym, n.leaf.rawVals)
	case nodeAnd:
		for _, c := range n.children {
			if err := walkAnd(c, visit); err != nil {
				return err
			}
		}
		return nil
	default:
		return fmt.Errorf("unreachable OR node after reduction: %v", n.kind)
	}
}

// ParseTree 把 RSQL filter 解析为全量布尔树（or(,) > and(;) > group；
// 跨字段 OR/分组 OR 合法，语料 341 例全过——jOOQ/Go/TS 引擎口径），供 SQL
// （Tree.SQL）、内存谓词（Tree.Predicate）与骨架（ParseFilter）共用；
// 长度护栏在此统一把守。fields == nil 为骨架模式：不校验白名单，字面量按
// 字符串放行。
func ParseTree(rawFilter string, fields map[string]FieldSpec) (Tree, error) {
	if len(rawFilter) > filterMaxLen {
		return Tree{}, ErrFilterComplex
	}
	p := &parser{src: rawFilter, fields: fields}
	root, err := p.parseOr(0)
	if err != nil {
		return Tree{}, err
	}
	if p.pos < len(p.src) { // 有剩余输入 = 括号不配对等
		return Tree{}, ErrFilterSyntax
	}
	return root, nil
}

// ---- 中性 AST：or(,) > and(;) > group/constraint；叶子带原始算子符号 ----

type nodeKind int

const (
	nodeAnd nodeKind = iota
	nodeOr
	nodeLeaf
)

// Tree 是 RSQL filter 的布尔树（叶子带原始算子符号与已转换字面量）。编译目标
// 两个：SQL() 参数化片段（gorm 形态）、Predicate() 内存谓词闭包。
type Tree struct {
	kind     nodeKind
	children []Tree
	leaf     *leafData
}

// leafData 是中性叶子：selector + 原始算子符号 + 归一算子码 + 原始/已转换字面量。
// 字面量在解析期按 FieldKind 预转换（保持错误时序：坏字面量在 parse 阶段即 400），
// SQL 与内存谓词两种编译目标共用；rawVals 保留通配原始形态供骨架回调
// （contains 的 ==*x* 剥壳只发生在编译侧，Visitor 与 Kotlin 正本同样拿到 *li*）。
type leafData struct {
	selector  string
	sym       string // 原始算子符号（骨架回调口径；OR 归约产物为 "=in="）
	field     FieldSpec
	op        string // 归一算子码：eq/ne/in/out/contains/gt/ge/lt/le
	vals      []string
	rawVals   []string // 原始字面量（contains 未剥壳；in/out 与 vals 同）
	converted []any
}

type parser struct {
	src    string
	pos    int
	fields map[string]FieldSpec
	nodes  int
}

func (p *parser) parseOr(depth int) (Tree, error) {
	if depth > filterMaxDepth {
		return Tree{}, ErrFilterComplex
	}
	first, err := p.parseAnd(depth)
	if err != nil {
		return Tree{}, err
	}
	rest := []Tree{first}
	for p.peek() == ',' {
		p.pos++
		next, err := p.parseAnd(depth)
		if err != nil {
			return Tree{}, err
		}
		rest = append(rest, next)
	}
	if len(rest) == 1 {
		return first, nil
	}
	return Tree{kind: nodeOr, children: rest}, nil
}

func (p *parser) parseAnd(depth int) (Tree, error) {
	first, err := p.parseGroup(depth)
	if err != nil {
		return Tree{}, err
	}
	rest := []Tree{first}
	for p.peek() == ';' {
		p.pos++
		next, err := p.parseGroup(depth)
		if err != nil {
			return Tree{}, err
		}
		rest = append(rest, next)
	}
	if len(rest) == 1 {
		return first, nil
	}
	return Tree{kind: nodeAnd, children: rest}, nil
}

func (p *parser) parseGroup(depth int) (Tree, error) {
	if depth > filterMaxDepth {
		return Tree{}, ErrFilterComplex
	}
	if p.peek() == '(' {
		p.pos++
		inner, err := p.parseOr(depth + 1)
		if err != nil {
			return Tree{}, err
		}
		if p.peek() != ')' {
			return Tree{}, ErrFilterSyntax
		}
		p.pos++
		return inner, nil
	}
	return p.parseConstraint()
}

var knownOps = map[string]string{
	"==": "eq", "!=": "ne", "=in=": "in", "=out=": "out",
	"=gt=": "gt", "=ge=": "ge", "=lt=": "lt", "=le=": "le",
}

// OpSymbol 归一算子码 → wire 符号（eq→"=="、contains→"==*x*"…），供
// query.ListSpec.Describe 渲染 OpenAPI 三件套与错误文案场合；未知码原样返回。
func OpSymbol(op string) string {
	switch op {
	case "eq":
		return "=="
	case "ne":
		return "!="
	case "in":
		return "=in="
	case "out":
		return "=out="
	case "contains":
		return "==*x*"
	case "gt":
		return "=gt="
	case "ge":
		return "=ge="
	case "lt":
		return "=lt="
	case "le":
		return "=le="
	}
	return op
}

func (p *parser) parseConstraint() (Tree, error) {
	p.nodes++
	if p.nodes > filterMaxNodes {
		return Tree{}, ErrFilterComplex
	}
	start := p.pos
	for p.pos < len(p.src) && strings.IndexByte("=!;<(),", p.src[p.pos]) < 0 {
		p.pos++
	}
	selector := p.src[start:p.pos]
	if selector == "" {
		return Tree{}, ErrFilterSyntax
	}
	sym := ""
	op := ""
	for raw, code := range knownOps {
		if strings.HasPrefix(p.src[p.pos:], raw) {
			sym, op = raw, code
			p.pos += len(raw)
			break
		}
	}
	if op == "" {
		return Tree{}, ErrFilterSyntax
	}
	field := FieldSpec{Kind: KindString} // 骨架模式：无白名单，按字符串放行
	if p.fields != nil {
		f, ok := p.fields[selector]
		if !ok {
			return Tree{}, fmt.Errorf("unknown filter selector: %s", selector)
		}
		field = f
	}

	var vals, rawVals []string
	if op == "in" || op == "out" {
		if p.peek() != '(' {
			return Tree{}, ErrFilterSyntax
		}
		p.pos++
		for {
			lit, ok := p.readLiteral()
			if !ok || lit == "" {
				return Tree{}, ErrFilterSyntax
			}
			// 列表项禁通配：* 只在 ==*x* 全包裹 contains 形态合法
			if strings.Contains(lit, "*") {
				return Tree{}, ErrFilterSyntax
			}
			vals = append(vals, lit)
			if p.peek() == ',' {
				p.pos++
				continue
			}
			break
		}
		if p.peek() != ')' {
			return Tree{}, ErrFilterSyntax
		}
		p.pos++
		rawVals = vals
	} else {
		rawLit, ok := p.readLiteral()
		if !ok || rawLit == "" {
			return Tree{}, ErrFilterSyntax
		}
		// 通配口径（标准 §四.2 + 语料定标 rev2）：仅 ==*x* 全包裹（内芯 x 非空）contains 合法；
		// 其余任何含 * 的字面量（前缀/后缀/内嵌/空芯 **/全包裹配非 == 算子）一律语法 400。
		if strings.Contains(rawLit, "*") {
			if op != "eq" || !(len(rawLit) > 2 && strings.HasPrefix(rawLit, "*") && strings.HasSuffix(rawLit, "*") &&
				!strings.Contains(rawLit[1:len(rawLit)-1], "*")) {
				return Tree{}, ErrFilterSyntax
			}
		}
		lit := rawLit
		if op == "eq" && len(rawLit) > 2 && strings.HasPrefix(rawLit, "*") && strings.HasSuffix(rawLit, "*") {
			op = "contains"
			lit = rawLit[1 : len(rawLit)-1]
		}
		vals = []string{lit}
		rawVals = []string{rawLit}
	}
	// 算子白名单在值解析与 ==*x*→contains 归一之后统一校验（数值字段 ==*10* 应报白名单错而非语法错）
	if p.fields != nil && !containsOp(field.Ops, op) {
		return Tree{}, fmt.Errorf("operator %s not allowed on selector %s", op, selector)
	}

	// 字面量按字段类型预转换（坏字面量在此即 400，与 SQL 编译期报错同口径）
	converted := make([]any, 0, len(vals))
	for _, v := range vals {
		cv, err := convertLiteral(field, v)
		if err != nil {
			return Tree{}, err
		}
		converted = append(converted, cv)
	}
	return Tree{kind: nodeLeaf, leaf: &leafData{
		selector: selector, sym: sym, field: field, op: op, vals: vals, rawVals: rawVals, converted: converted,
	}}, nil
}

// readLiteral 读一个字面量：裸形态读到下一个语法字符（; , ( )）为止；双引号/
// 单引号形态（与 Kotlin 家族三方 rsql-parser 对齐）可包含语法字符，反斜杠可
// 转义包裹引号自身与反斜杠。返回 (值, ok)：引号未闭合 → ok=false；裸形态的
// 空串与空引号（""）值均为空串——两种空字面量一律 400（上层统一拒绝）。
func (p *parser) readLiteral() (string, bool) {
	if q := p.peek(); q == '"' || q == '\'' {
		p.pos++
		var b strings.Builder
		for p.pos < len(p.src) {
			c := p.src[p.pos]
			if c == '\\' && p.pos+1 < len(p.src) && (p.src[p.pos+1] == q || p.src[p.pos+1] == '\\') {
				b.WriteByte(p.src[p.pos+1])
				p.pos += 2
				continue
			}
			if c == q {
				p.pos++
				return b.String(), true
			}
			b.WriteByte(c)
			p.pos++
		}
		return "", false
	}
	start := p.pos
	for p.pos < len(p.src) && strings.IndexByte(";,()", p.src[p.pos]) < 0 {
		p.pos++
	}
	return p.src[start:p.pos], true
}

func (p *parser) peek() byte {
	if p.pos >= len(p.src) {
		return 0
	}
	return p.src[p.pos]
}

func containsOp(ops []string, op string) bool {
	for _, o := range ops {
		if o == op {
			return true
		}
	}
	return false
}

// ---- 方言归约（仅 ParseFilter 骨架子集）：OR 仅同字段包含极性值并组，无损归约为一次 =in= ----

func reduceOrGroups(n Tree) (Tree, error) {
	switch n.kind {
	case nodeLeaf:
		return n, nil
	case nodeAnd:
		for i, c := range n.children {
			r, err := reduceOrGroups(c)
			if err != nil {
				return Tree{}, err
			}
			n.children[i] = r
		}
		return n, nil
	default:
		return mergeOrGroup(n)
	}
}

func mergeOrGroup(or Tree) (Tree, error) {
	var selector string
	var field FieldSpec
	var vals, rawVals []string
	var converted []any
	for _, c := range or.children {
		if c.kind != nodeLeaf {
			return Tree{}, errors.New("OR groups must be flat same-field value unions; use =in= for multi-value fields")
		}
		l := c.leaf
		switch {
		case l.op == "contains":
			return Tree{}, fmt.Errorf("Wildcard contains is not supported inside OR groups: %s==*value*", l.selector)
		case l.op != "eq" && l.op != "in":
			return Tree{}, fmt.Errorf("OR is only supported over ==/=in= of one field; use =in= for multi-value fields, got: %s", l.sym)
		}
		if selector == "" {
			selector, field = l.selector, l.field
		} else if selector != l.selector {
			return Tree{}, errors.New("Cross-field OR is not supported; use =in= for multi-value fields")
		}
		vals = append(vals, l.vals...)
		rawVals = append(rawVals, l.rawVals...)
		converted = append(converted, l.converted...)
	}
	return Tree{kind: nodeLeaf, leaf: &leafData{
		selector: selector, sym: "=in=", field: field, op: "in",
		vals: vals, rawVals: rawVals, converted: converted,
	}}, nil
}
