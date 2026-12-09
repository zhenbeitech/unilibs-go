package rsql

// AST → 内存谓词闭包（自 query 的 memory.go 拆入，2026-10-27 rsql 拆包：
// 谓词编译访问叶子内部结构与 FieldKind，与 AST 同居）。与 SQL 形态的语义差异
// 见姊妹包 query 的 memory.go 头注：Compute 字段（SQL 伪字段）不支持内存过滤，
// filter 引用即 400。
//
// 记录取值口径：get(selector) 返回 nil = 缺值，缺值不命中任何条件（对齐
// SQL NULL 不参与匹配）；eq 精确匹配区分大小写，contains/q 不区分大小写
//（对齐 SQL LIKE 的常见不区分大小写排序规则）。

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Predicate 把布尔树编译为内存谓词闭包（编译期发现 Compute 字段即报错，
// 400 语义）；get(selector) 返回 nil = 缺值不命中。
func (t Tree) Predicate() (func(get func(string) any) bool, error) {
	return compileMemoryNode(t)
}

// ---- 谓词编译：AST → 闭包树 ----

func compileMemoryNode(n Tree) (func(func(string) any) bool, error) {
	switch n.kind {
	case nodeLeaf:
		return compileMemoryLeaf(n.leaf)
	case nodeAnd:
		fns, err := compileMemoryChildren(n)
		if err != nil {
			return nil, err
		}
		return func(get func(string) any) bool {
			for _, f := range fns {
				if !f(get) {
					return false
				}
			}
			return true
		}, nil
	default: // nodeOr（全量文法：跨字段/分组 OR 合法，语料口径）
		fns, err := compileMemoryChildren(n)
		if err != nil {
			return nil, err
		}
		return func(get func(string) any) bool {
			for _, f := range fns {
				if f(get) {
					return true
				}
			}
			return false
		}, nil
	}
}

func compileMemoryChildren(n Tree) ([]func(func(string) any) bool, error) {
	fns := make([]func(func(string) any) bool, 0, len(n.children))
	for _, c := range n.children {
		f, err := compileMemoryNode(c)
		if err != nil {
			return nil, err
		}
		fns = append(fns, f)
	}
	return fns, nil
}

func compileMemoryLeaf(l *leafData) (func(func(string) any) bool, error) {
	if l.field.Compute != nil {
		return nil, fmt.Errorf("selector %s does not support memory filtering", l.selector)
	}
	kind, lits := l.field.Kind, l.converted
	return func(get func(string) any) bool {
		v := get(l.selector)
		if v == nil {
			return false
		}
		return matchOp(v, l.op, lits, kind)
	}, nil
}

func matchOp(v any, op string, lits []any, kind FieldKind) bool {
	switch op {
	case "in":
		for _, lit := range lits {
			if valueEquals(v, lit, kind) {
				return true
			}
		}
		return false
	case "out":
		for _, lit := range lits {
			if valueEquals(v, lit, kind) {
				return false
			}
		}
		return true
	case "contains":
		s, ok := AsText(v)
		if !ok {
			return false
		}
		sub, _ := AsText(lits[0])
		return strings.Contains(strings.ToLower(s), strings.ToLower(sub))
	case "eq":
		return valueEquals(v, lits[0], kind)
	case "ne":
		return !valueEquals(v, lits[0], kind)
	}
	c, ok := compareValue(v, lits[0], kind)
	if !ok {
		return false
	}
	switch op {
	case "gt":
		return c > 0
	case "ge":
		return c >= 0
	case "lt":
		return c < 0
	case "le":
		return c <= 0
	}
	return false
}

func valueEquals(v, lit any, kind FieldKind) bool {
	c, ok := compareValue(v, lit, kind)
	return ok && c == 0
}

// compareValue 比较记录值与已转换字面量（kind 驱动）；类型不符返回 ok=false
// （不命中，不报错——记录侧取值宽松）。
func compareValue(v, lit any, kind FieldKind) (int, bool) {
	switch kind {
	case KindNumber:
		fv, ok := asFloat(v)
		if !ok {
			return 0, false
		}
		fl, ok := asFloat(lit)
		if !ok {
			return 0, false
		}
		switch {
		case fv < fl:
			return -1, true
		case fv > fl:
			return 1, true
		}
		return 0, true
	case KindTime:
		tv, ok := asTime(v)
		if !ok {
			return 0, false
		}
		tl, ok := asTime(lit)
		if !ok {
			return 0, false
		}
		switch {
		case tv.Before(tl):
			return -1, true
		case tv.After(tl):
			return 1, true
		}
		return 0, true
	case KindBool:
		bv, ok := v.(bool)
		if !ok {
			return 0, false
		}
		bl, ok := lit.(bool)
		if !ok {
			return 0, false
		}
		switch {
		case !bv && bl:
			return -1, true
		case bv && !bl:
			return 1, true
		}
		return 0, true
	}
	sv, ok := AsText(v)
	if !ok {
		return 0, false
	}
	sl, _ := AsText(lit)
	return strings.Compare(sv, sl), true
}

// AsText 把记录值宽松文本化（string/bool/数值），供谓词与 q 搜索
// （姊妹包 query 的内存形态）共用；不可文本化返回 false。
func AsText(v any) (string, bool) {
	switch t := v.(type) {
	case string:
		return t, true
	case bool:
		if t {
			return "true", true
		}
		return "false", true
	case int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64, float32, float64:
		return fmt.Sprint(t), true
	}
	return "", false
}

// asFloat 宽松数值：数值类型直取，字符串尝试解析（记录侧字段可能以字符串承载）。
func asFloat(v any) (float64, bool) {
	if f, ok := numericValue(v); ok {
		return f, true
	}
	if s, ok := v.(string); ok {
		f, err := strconv.ParseFloat(s, 64)
		return f, err == nil
	}
	return 0, false
}

// numericValue 只认数值类型（字符串不猜），供比较路径使用。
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

func asTime(v any) (time.Time, bool) {
	switch t := v.(type) {
	case time.Time:
		return t, true
	case string:
		p, err := parseTimeLiteral(t)
		return p, err == nil
	}
	return time.Time{}, false
}
