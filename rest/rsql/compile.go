package rsql

// AST → 参数化 SQL 片段（gorm 形态）。编译产物禁止拼接字段名以外的任何输入。

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// SQL 把布尔树编译为参数化 SQL 片段（gorm 形态）。
func (n Tree) SQL() (string, []any, error) {
	if n.kind == nodeLeaf {
		return n.leaf.sql()
	}
	sep := " AND "
	if n.kind == nodeOr {
		sep = " OR "
	}
	parts := make([]string, 0, len(n.children))
	var args []any
	for _, c := range n.children {
		w, a, err := c.SQL()
		if err != nil {
			return "", nil, err
		}
		if c.kind != nodeLeaf {
			w = "(" + w + ")"
		}
		parts = append(parts, w)
		args = append(args, a...)
	}
	return strings.Join(parts, sep), args, nil
}

func (l *leafData) sql() (string, []any, error) {
	if l.field.Compute != nil {
		return l.field.Compute(l.op, l.vals)
	}
	return compileLeaf(l.field, l.op, l.vals)
}

// compileLeaf 把单列约束编译为参数化条件；字面量按字段类型校验（标准 §四.2/§五）。
func compileLeaf(f FieldSpec, op string, vals []string) (string, []any, error) {
	col := f.Column
	switch op {
	case "contains":
		return col + " LIKE ?", []any{"%" + escapeLike(vals[0]) + "%"}, nil
	case "in", "out":
		args := make([]any, 0, len(vals))
		for _, v := range vals {
			arg, err := convertLiteral(f, v)
			if err != nil {
				return "", nil, err
			}
			args = append(args, arg)
		}
		keyword := "IN"
		if op == "out" {
			keyword = "NOT IN"
		}
		return col + " " + keyword + " (" + strings.Repeat("?,", len(args)-1) + "?)", args, nil
	}

	arg, err := convertLiteral(f, vals[0])
	if err != nil {
		return "", nil, err
	}
	switch op {
	case "eq":
		return col + " = ?", []any{arg}, nil
	case "ne":
		return col + " <> ?", []any{arg}, nil
	case "gt":
		return col + " > ?", []any{arg}, nil
	case "ge":
		return col + " >= ?", []any{arg}, nil
	case "lt":
		return col + " < ?", []any{arg}, nil
	case "le":
		return col + " <= ?", []any{arg}, nil
	}
	return "", nil, ErrFilterSyntax
}

func convertLiteral(f FieldSpec, lit string) (any, error) {
	switch f.Kind {
	case KindNumber:
		if !isDecimalLiteral(lit) {
			return nil, fmt.Errorf("invalid number literal: %s", lit)
		}
		n, err := strconv.ParseFloat(lit, 64)
		if err != nil { // 含上溢（±Inf，ParseFloat 带 ErrRange）→ 一律 400
			return nil, fmt.Errorf("invalid number literal: %s", lit)
		}
		return n, nil
	case KindTime:
		t, err := parseTimeLiteral(lit)
		if err != nil {
			return nil, fmt.Errorf("invalid time literal: %s", lit)
		}
		return t, nil
	case KindBool:
		switch lit {
		case "true":
			return true, nil
		case "false":
			return false, nil
		}
		return nil, fmt.Errorf("invalid bool literal: %s", lit)
	}
	return lit, nil
}

// isDecimalLiteral 只认十进制形态（可选符号 + 整数/小数 + 可选十进制指数）：
// strconv.ParseFloat 额外接受的 NaN/Inf 词面与十六进制浮点（0x1p-2）不是
// wire 词汇，词法即拒（HexFloat/Inf 进 SQL 参数的行为不可预期）。
func isDecimalLiteral(s string) bool {
	i := 0
	if i < len(s) && (s[i] == '+' || s[i] == '-') {
		i++
	}
	digits := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		digits, i = digits+1, i+1
	}
	if i < len(s) && s[i] == '.' {
		i++
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			digits, i = digits+1, i+1
		}
	}
	if digits == 0 {
		return false
	}
	if i == len(s) {
		return true
	}
	if s[i] != 'e' && s[i] != 'E' {
		return false
	}
	i++
	if i < len(s) && (s[i] == '+' || s[i] == '-') {
		i++
	}
	exp := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		exp, i = exp+1, i+1
	}
	return exp > 0 && i == len(s)
}

// parseTimeLiteral 接受 ISO-8601 三形态：RFC3339（带时区，保留原偏移）、
// 无时区日期时间、纯日期——后两者按服务器本地时区解析（标准 §五.4：naive
// 字面量是本地墙钟；与根包 FlexTime 同口径，body 与 filter 同一字面量值相等）。
func parseTimeLiteral(lit string) (time.Time, error) {
	if t, err := time.Parse(time.RFC3339, lit); err == nil {
		return t, nil
	}
	for _, layout := range []string{"2006-01-02T15:04:05", "2006-01-02"} {
		if t, err := time.ParseInLocation(layout, lit, time.Local); err == nil {
			return t, nil
		}
	}
	return time.Time{}, fmt.Errorf("invalid time literal %q", lit)
}

// EscapeLike 转义 LIKE 通配符（\ % _），供 SQL 编译与 q 搜索列（姊妹包 query）
// 共用。
func EscapeLike(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}

func escapeLike(s string) string { return EscapeLike(s) }
