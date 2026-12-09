package query

// keyset.go——cursor 分页的 SQL 下半截（标准 §四.5）：姊妹包 pagination 给了
// 游标编解码（EncodeCursor/DecodeCursor）与唯一列守卫（EnsureUniqueSortKey），
// 但「排序键值 → 下一页 WHERE」的 keyset 谓词编译此前留给消费方手写——这恰是
// keyset 分页最容易写错的部分（并列键逐列展开、降序方向翻转），必须收进库。
// 端到端接线形态：
//
//	c, err := query.ParseQuery(values, spec)
//	if cur := values.Get("cursor"); cur != "" {
//	    keys, err := pagination.DecodeCursor(cur)      // 数值回读 float64、时间回读字符串
//	    keys[0] = 归一(keys[0])                          // 资源侧按自身键型重定型
//	    kw, kargs, err := query.KeysetWhere(c.Sorts, spec.Sortable, keys)
//	    if c.Where != "" { c.Where = "(" + kw + ") AND (" + c.Where + ")" }
//	    else             { c.Where = kw }
//	    c.Args = append(kargs, c.Args...)
//	}
//
// 生成元组比较的 OR 展开（数据库可移植——`(a,b) > (?,?)` 行值比较并非全库
// 支持）：sort=created_at,-id → `(created_at > ?) OR (created_at = ? AND id < ?)`。
// SQL 三值逻辑下列值为 NULL 的行不参与 keyset 匹配——唯一列兜底列应 NOT NULL
//（EnsureUniqueSortKey 已要求唯一列，此为接线注意项）。

import (
	"errors"
	"fmt"
	"strings"
)

// ErrKeysetMismatch cursor 键序与当前排序不匹配（键数 ≠ 排序数、键值为
// null）——恒 400 invalid cursor 语义（标准 §四.5：客户端重拉首页，不降级），
// 区别于 IsSpecError 的 500 语义配置错。
var ErrKeysetMismatch = errors.New("invalid cursor: sort keys do not match the current sort")

// KeysetWhere 把 cursor 解码出的排序键值编译为「取下一页」的参数化 WHERE
//（gorm 形态 ? 占位）。order 是生效排序（Compiled.Sorts / ParseSorts 产物），
// sortable 是 selector→列映射，keys 与 order 一一对应（DecodeCursor 产物，
// 资源侧已按键型重定型——本件只摆占位，不关心值类型）。
// 空排序 / 未知 selector → ErrBadSpec（500 语义）；键数不匹配或含 null 键
// → ErrKeysetMismatch（400 语义）。
func KeysetWhere(order []SortSpec, sortable map[string]string, keys []any) (string, []any, error) {
	if len(order) == 0 {
		return "", nil, fmt.Errorf("%w: keyset pagination requires a sort order", ErrBadSpec)
	}
	if len(keys) != len(order) {
		return "", nil, ErrKeysetMismatch
	}
	cols := make([]string, len(order))
	for i, s := range order {
		col, ok := sortable[s.Selector]
		if !ok {
			return "", nil, fmt.Errorf("%w: sort selector %q has no column mapping", ErrBadSpec, s.Selector)
		}
		cols[i] = col
	}
	for i, k := range keys {
		if k == nil {
			return "", nil, fmt.Errorf("%w: sort key %d is null", ErrKeysetMismatch, i+1)
		}
	}

	var disjuncts []string
	var args []any
	for i := range order {
		op := ">"
		if order[i].Desc {
			op = "<"
		}
		parts := make([]string, 0, i+1)
		for j := 0; j < i; j++ { // 前序键全等 + 当前键严格比较
			parts = append(parts, cols[j]+" = ?")
			args = append(args, keys[j])
		}
		parts = append(parts, cols[i]+" "+op+" ?")
		args = append(args, keys[i])
		disjuncts = append(disjuncts, "("+strings.Join(parts, " AND ")+")")
	}
	return strings.Join(disjuncts, " OR "), args, nil
}
