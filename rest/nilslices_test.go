package rest

import (
	"encoding/json"
	"slices"
	"testing"
	"time"
)

type guardRow struct {
	Name string   `json:"name"`
	Tags []string `json:"tags"`
}

type guardResp struct {
	Name    string           `json:"name"`
	Items   []guardRow       `json:"items"`             // 顶层集合
	Attrs   map[string][]int `json:"attrs"`             // map 值里的切片
	Hidden  []string         `json:"-"`                 // 不序列化
	Partial []string         `json:"partial,omitempty"` // omitempty 同样违规（字段缺席 ≠ 恒为 []）
	ignored []string         // 未导出，encoding/json 不序列化
}

type guardOpaque struct {
	Payload []string // MarshalJSON 自管 wire 形态，内部 nil 不代表出网 null
}

func (guardOpaque) MarshalJSON() ([]byte, error) { return json.Marshal(struct{}{}) }

type guardMarshalHolder struct {
	Opaque guardOpaque `json:"opaque"`
	When   FlexTime    `json:"when"` // FlexTime 实现 Marshaler（且内嵌 time.Time 也是）
	Raw    []byte      `json:"raw"`  // base64 字符串语义，非数组
	Next   *guardResp  `json:"next"` // nil 指针 = 对象允许 null
}

// nil 切片守卫（§五.3/§六.4「响应集合字段恒为 []」）：报出会序列化为
// null 的 nil 切片路径（路径用 wire 名 = json tag 名，缺省回落字段名）；
// json:"-"、未导出、Marshaler 自管、[]byte、nil 指针/nil map 不报。
func TestNilSlicePaths(t *testing.T) {
	v := &guardResp{
		Name:  "x",
		Attrs: map[string][]int{"ok": {1}, "bad": nil},
	}
	got := NilSlicePaths(v)
	want := []string{"items", "attrs[bad]", "partial"}
	if !slices.Equal(got, want) {
		t.Fatalf("paths: got %v want %v", got, want)
	}

	// 全合规：空切片（[]）与 nil map 不报
	v.Items = []guardRow{}
	v.Attrs = nil
	v.Partial = []string{}
	if got := NilSlicePaths(v); len(got) != 0 {
		t.Fatalf("compliant sample must be clean, got %v", got)
	}

	// 嵌套：切片元素里的 struct 字段
	nested := &guardResp{Items: []guardRow{{Name: "a"}, {Name: "b", Tags: nil}}}
	if got := NilSlicePaths(nested); !slices.Equal(got, []string{"items[0].tags", "items[1].tags", "partial"}) {
		t.Fatalf("nested: %v", got)
	}

	// Marshaler 自管 / FlexTime / []byte / nil 指针：全部不报
	holder := &guardMarshalHolder{When: FlexTime{}}
	if got := NilSlicePaths(holder); len(got) != 0 {
		t.Fatalf("opaque fields must be skipped, got %v", got)
	}

	// 非指针直接传值；顶层 nil 切片报 (root)
	if got := NilSlicePaths(guardRow{}); !slices.Equal(got, []string{"tags"}) {
		t.Fatalf("value sample: %v", got)
	}
	if got := NilSlicePaths([]string(nil)); !slices.Equal(got, []string{"(root)"}) {
		t.Fatalf("root nil slice: %v", got)
	}
	if got := NilSlicePaths(42); len(got) != 0 {
		t.Fatalf("scalar: %v", got)
	}
	if got := NilSlicePaths(nil); len(got) != 0 {
		t.Fatalf("nil: %v", got)
	}
	// time.Time（实现 Marshaler）与自引用结构不死循环
	type loop struct {
		Next *loop     `json:"next"`
		T    time.Time `json:"t"`
	}
	l := &loop{}
	l.Next = l
	if got := NilSlicePaths(l); len(got) != 0 {
		t.Fatalf("loop: %v", got)
	}
}
