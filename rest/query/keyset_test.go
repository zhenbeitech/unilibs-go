package query

import (
	"errors"
	"strings"
	"testing"

	"code.zhenbei.tech/unilibs/rest/rsql"
)

// keyset 谓词编译（§四.5 cursor 的 SQL 下半截）：并列键逐列 OR 展开、
// 降序方向翻转、参数顺序与占位一一对应。
func TestKeysetWhere(t *testing.T) {
	sortable := userSpec().Sortable

	// §四.5 标准形态 sort=created_at,-id：升序键 > 、降序键 <
	order := []SortSpec{{Selector: "created_at"}, {Selector: "id", Desc: true}}
	where, args, err := KeysetWhere(order, sortable, []any{"2026-08-01T00:00:00", int64(42)})
	if err != nil {
		t.Fatal(err)
	}
	want := "(created_at > ?) OR (created_at = ? AND id < ?)"
	if where != want {
		t.Fatalf("where: %q want %q", where, want)
	}
	if len(args) != 3 || args[0] != args[1] || args[2] != int64(42) {
		t.Fatalf("args: %v", args)
	}

	// 单键：无前序等值段
	where, args, err = KeysetWhere(order[:1], sortable, []any{"2026-08-01"})
	if err != nil || where != "(created_at > ?)" || len(args) != 1 {
		t.Fatalf("single key: %q %v %v", where, args, err)
	}

	// 全降序三键：展开长度 = n 项、参数 = n(n+1)/2
	asc3 := []SortSpec{{Selector: "id", Desc: true}, {Selector: "name", Desc: true}, {Selector: "created_at"}}
	sortable3 := map[string]string{"id": "id", "name": "name", "created_at": "created_at"}
	where, args, err = KeysetWhere(asc3, sortable3, []any{int64(7), "a", "2026-01-01"})
	if err != nil {
		t.Fatal(err)
	}
	want3 := "(id < ?) OR (id = ? AND name < ?) OR (id = ? AND name = ? AND created_at > ?)"
	if where != want3 || len(args) != 6 {
		t.Fatalf("three keys: %q %v", where, args)
	}
}

// 键序不匹配 / null 键 → 400 invalid cursor 语义；空排序 / 未知 selector
// → spec 配置错（500 语义）——两族错误分流。
func TestKeysetWhereErrors(t *testing.T) {
	sortable := userSpec().Sortable
	order := []SortSpec{{Selector: "created_at"}, {Selector: "id", Desc: true}}

	_, _, err := KeysetWhere(order, sortable, []any{"t"})
	if !errors.Is(err, ErrKeysetMismatch) || IsSpecError(err) {
		t.Fatalf("count mismatch: %v", err)
	}
	_, _, err = KeysetWhere(order, sortable, []any{"t", nil})
	if !errors.Is(err, ErrKeysetMismatch) {
		t.Fatalf("null key: %v", err)
	}
	_, _, err = KeysetWhere(nil, sortable, nil)
	if !IsSpecError(err) {
		t.Fatalf("empty order must be spec error: %v", err)
	}
	_, _, err = KeysetWhere([]SortSpec{{Selector: "bogus"}}, sortable, []any{1})
	if !IsSpecError(err) {
		t.Fatalf("unknown selector must be spec error: %v", err)
	}
}

// 端到端接线形态：ParseQuery 产物 Sorts + 手搓的 DecodeCursor 回读值
//（数值 float64、时间字符串——README 既定口径，资源侧重定型后进编译），
// keyset 条件与 filter 组合、参数序 keyset 在前。
func TestKeysetWireUpWithParseQuery(t *testing.T) {
	c := mustParse(t, userSpec(), "filter=status==active&sort=-created_at,-id")
	if len(c.Sorts) != 2 || c.Sorts[0].Selector != "created_at" || !c.Sorts[0].Desc ||
		c.Sorts[1].Selector != "id" || !c.Sorts[1].Desc {
		t.Fatalf("Sorts: %+v", c.Sorts)
	}

	// 模拟 DecodeCursor 回读：时间字符串已重定型、数值 float64→int64
	keys := []any{"2026-08-01T00:00:00", int64(float64(42))}
	kw, kargs, err := KeysetWhere(c.Sorts, userSpec().Sortable, keys)
	if err != nil {
		t.Fatal(err)
	}
	combined := "(" + kw + ") AND (" + c.Where + ")"
	args := append(kargs, c.Args...)
	want := "((created_at < ?) OR (created_at = ? AND id < ?)) AND (status = ?)"
	if combined != want || len(args) != 4 {
		t.Fatalf("combined: %q %v", combined, args)
	}

	// DefaultSort 也进 Sorts（无 sort 参数场合 keyset 仍有键序可用）
	c = mustParse(t, userSpec(), "")
	if len(c.Sorts) != 1 || c.Sorts[0].Selector != "id" || !c.Sorts[0].Desc {
		t.Fatalf("default Sorts: %+v", c.Sorts)
	}
	if _, _, err := KeysetWhere(c.Sorts, userSpec().Sortable, []any{int64(1)}); err != nil {
		t.Fatal(err)
	}
}

// q 长度护栏（与 filter 护栏同一纪律）：>MaxQLen 字节 → 400，恰好上限通过。
func TestQLengthGuardrail(t *testing.T) {
	if _, err := ParseQuery(rsql.ParseRawQuery("q="+strings.Repeat("字", 200)), userSpec()); err != ErrQLong {
		t.Fatalf("SQL path: want ErrQLong, got %v", err)
	}
	if _, err := ParseMemoryQuery(rsql.ParseRawQuery("q="+strings.Repeat("b", MaxQLen+1)), memSpec()); err != ErrQLong {
		t.Fatalf("memory path: want ErrQLong, got %v", err)
	}
	mustParse(t, userSpec(), "q="+strings.Repeat("a", MaxQLen))
	mustMem(t, memSpec(), "q="+strings.Repeat("a", MaxQLen))
}
