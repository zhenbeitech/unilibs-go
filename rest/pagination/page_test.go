package pagination

import (
	"encoding/json"
	"errors"
	"net/url"
	"testing"
)

func TestParsePageQuery(t *testing.T) {
	// 空白/缺席 → 缺省 1/20；越界钳制不报错（标准 §四.4/§八.6）
	p, err := ParsePageQuery(url.Values{})
	if err != nil || p != (PageQuery{Page: 1, Size: 20}) {
		t.Fatalf("empty: %+v %v", p, err)
	}
	p, err = ParsePageQuery(url.Values{"page": {" "}, "size": {"  "}})
	if err != nil || p.Page != 1 || p.Size != 20 {
		t.Fatalf("blank: %+v %v", p, err)
	}
	p, err = ParsePageQuery(url.Values{"page": {"3"}, "size": {"50"}})
	if err != nil || p.Page != 3 || p.Size != 50 {
		t.Fatalf("normal: %+v %v", p, err)
	}
	if p.Offset() != 100 {
		t.Fatalf("offset: %d", p.Offset())
	}
	p, err = ParsePageQuery(url.Values{"page": {"-7"}, "size": {"999"}})
	if err != nil || p.Page != 1 || p.Size != 100 {
		t.Fatalf("clamp: %+v %v", p, err)
	}
	// 非整数 → 哨兵错误（400 语义），与钳制口径分流
	for raw, want := range map[string]error{
		"page": ErrInvalidPage, "size": ErrInvalidSize,
	} {
		for _, bad := range []string{"abc", "1.5", "0x10", "1e2", ""} {
			if bad == "" {
				continue // 空串 = 缺席走缺省，上面已覆盖
			}
			_, err := ParsePageQuery(url.Values{raw: {bad}})
			if !errors.Is(err, want) {
				t.Fatalf("%s=%q: want %v, got %v", raw, bad, want, err)
			}
		}
	}
	// 首个错参即返回：page 非法时 size 不再解析
	if _, err := ParsePageQuery(url.Values{"page": {"x"}, "size": {"y"}}); !errors.Is(err, ErrInvalidPage) {
		t.Fatalf("first bad param wins: %v", err)
	}
}

func TestPageQueryNormalize(t *testing.T) {
	cases := []struct {
		in   PageQuery
		want PageQuery
	}{
		{PageQuery{}, PageQuery{Page: 1, Size: 20}},
		{PageQuery{Page: -3, Size: 0}, PageQuery{Page: 1, Size: 20}},
		{PageQuery{Page: 2, Size: 500}, PageQuery{Page: 2, Size: 100}},
		{PageQuery{Page: 7, Size: 50}, PageQuery{Page: 7, Size: 50}},
	}
	for _, c := range cases {
		p := c.in
		p.Normalize()
		if p != c.want {
			t.Fatalf("Normalize(%+v) = %+v, want %+v", c.in, p, c.want)
		}
	}
}

func TestClampPageClampSize(t *testing.T) {
	if ClampPage(0) != 1 || ClampPage(-2) != 1 || ClampPage(5) != 5 {
		t.Fatal("ClampPage")
	}
	if ClampSize(0) != 20 || ClampSize(-1) != 20 || ClampSize(101) != 100 || ClampSize(50) != 50 {
		t.Fatal("ClampSize")
	}
}

func TestPageQueryOffset(t *testing.T) {
	p := PageQuery{Page: 3, Size: 20}
	p.Normalize()
	if got := p.Offset(); got != 40 {
		t.Fatalf("Offset = %d, want 40", got)
	}
}

func TestOfEnvelope(t *testing.T) {
	res := Of([]int{1}, 2, 20, 21)
	if res.Pagination != (Pagination{Total: 21, Size: 20, Page: 2, Pages: 2}) {
		t.Fatalf("Of pagination = %+v", res.Pagination)
	}
	// total=0 时 pages=0；size 守卫
	if got := Of[int](nil, 1, 20, 0); got.Pagination.Pages != 0 || got.Data == nil {
		t.Fatalf("empty total: %+v", got.Pagination)
	}
}

func TestAllEnvelope(t *testing.T) {
	res := All([]string{"a", "b"})
	if res.Pagination != (Pagination{Total: 2, Size: 2, Page: 1, Pages: 1}) {
		t.Fatalf("All pagination = %+v", res.Pagination)
	}
	if empty := All[int](nil); empty.Data == nil || empty.Pagination.Total != 0 {
		t.Fatalf("All(nil) should yield empty array, got %+v", empty)
	}
}

func TestEmptyEnvelope(t *testing.T) {
	res := Empty[int](3, 20)
	if len(res.Data) != 0 || res.Pagination != (Pagination{Total: 0, Size: 20, Page: 3, Pages: 0}) {
		t.Fatalf("Empty = %+v", res)
	}
}

func TestSliceEnvelope(t *testing.T) {
	data := []int{1, 2, 3, 4, 5}
	res := Slice(data, 2, 2)
	if len(res.Data) != 2 || res.Data[0] != 3 || res.Pagination.Total != 5 ||
		res.Pagination.Page != 2 || res.Pagination.Size != 2 || res.Pagination.Pages != 3 {
		t.Fatalf("Slice mid = %+v", res)
	}
	// 越界页：from 钳制到 len → 空页（Kotlin Pages.slice 同口径）
	res = Slice(data, 99, 2)
	if res.Pagination.Page != 99 || len(res.Data) != 0 || res.Pagination.Total != 5 {
		t.Fatalf("Slice tail = %+v", res)
	}
	// 非法参数钳制：page 0→1、size 0→20
	res = Slice(data, 0, 0)
	if res.Pagination.Page != 1 || res.Pagination.Size != 20 || len(res.Data) != 5 {
		t.Fatalf("Slice clamp = %+v", res)
	}
}

func TestMapPage(t *testing.T) {
	src := Of([]int{1, 2}, 1, 20, 2)
	mapped := MapPage(src, func(v int) string { return "n" })
	if len(mapped.Data) != 2 || mapped.Data[1] != "n" || mapped.Pagination != src.Pagination {
		t.Fatalf("MapPage = %+v", mapped)
	}
	if MapPage[int](nil, func(int) string { return "" }) != nil {
		t.Fatal("MapPage(nil) = nil")
	}
}

func TestPageResultJSONShape(t *testing.T) {
	b, err := json.Marshal(Of([]int{1}, 1, 20, 1))
	if err != nil {
		t.Fatal(err)
	}
	want := `{"data":[1],"pagination":{"total":1,"size":20,"page":1,"pages":1}}`
	if string(b) != want {
		t.Fatalf("wire shape = %s", b)
	}
}
