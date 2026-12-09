package pagination

import "testing"

// Link 头（RFC 8288）：URL 编码由 net/url 统一处理——既有参数保留、
// page/size/cursor 替换、键按字母序重排（Encode 规范序）。

func TestLinksMiddlePageFullSet(t *testing.T) {
	base := "https://api.example.com/items?filter=status%3D%3Dactive&size=30"
	got := Links(base, 3, 30, 200) // 7 页
	want := `<https://api.example.com/items?filter=status%3D%3Dactive&page=1&size=30>; rel="first", ` +
		`<https://api.example.com/items?filter=status%3D%3Dactive&page=2&size=30>; rel="prev", ` +
		`<https://api.example.com/items?filter=status%3D%3Dactive&page=4&size=30>; rel="next", ` +
		`<https://api.example.com/items?filter=status%3D%3Dactive&page=7&size=30>; rel="last"`
	if got != want {
		t.Fatalf("Links =\n%s\nwant\n%s", got, want)
	}
}

func TestLinksEdgePages(t *testing.T) {
	base := "https://api.example.com/items"
	// 首页：无 first/prev（first == 自身）
	if got, want := Links(base, 1, 30, 200),
		`<https://api.example.com/items?page=2&size=30>; rel="next", `+
			`<https://api.example.com/items?page=7&size=30>; rel="last"`; got != want {
		t.Fatalf("first page = %s", got)
	}
	// 末页：无 next/last（last == 自身）
	if got, want := Links(base, 7, 30, 200),
		`<https://api.example.com/items?page=1&size=30>; rel="first", `+
			`<https://api.example.com/items?page=6&size=30>; rel="prev"`; got != want {
		t.Fatalf("last page = %s", got)
	}
}

func TestLinksDegenerate(t *testing.T) {
	base := "https://api.example.com/items"
	if got := Links(base, 1, 30, 30); got != "" { // 单页：无可导航
		t.Fatalf("single page = %s", got)
	}
	if got := Links(base, 1, 30, 0); got != "" { // 无 total
		t.Fatalf("no total = %s", got)
	}
	if got := Links(base, 8, 30, 200); got != "" { // 页码越界
		t.Fatalf("out of range = %s", got)
	}
}

func TestLinksReplacesPagingParams(t *testing.T) {
	// 既有 page/size 被替换而非重复；其余参数（q）原样保留
	base := "https://api.example.com/items?page=3&q=active&size=30"
	if got, want := Links(base, 3, 30, 200),
		`<https://api.example.com/items?page=1&q=active&size=30>; rel="first", `+
			`<https://api.example.com/items?page=2&q=active&size=30>; rel="prev", `+
			`<https://api.example.com/items?page=4&q=active&size=30>; rel="next", `+
			`<https://api.example.com/items?page=7&q=active&size=30>; rel="last"`; got != want {
		t.Fatalf("Links =\n%s\nwant\n%s", got, want)
	}
}

func TestCursorLink(t *testing.T) {
	if got, want := CursorLink("https://api.example.com/items?limit=30", "abc"),
		`<https://api.example.com/items?cursor=abc&limit=30>; rel="next"`; got != want {
		t.Fatalf("CursorLink = %s", got)
	}
	// 已到底：不出 next
	if got := CursorLink("https://api.example.com/items?limit=30", ""); got != "" {
		t.Fatalf("no next = %s", got)
	}
	// 旧 cursor 被替换而非重复
	if got, want := CursorLink("https://api.example.com/items?cursor=old&limit=30", "new"),
		`<https://api.example.com/items?cursor=new&limit=30>; rel="next"`; got != want {
		t.Fatalf("replace cursor = %s", got)
	}
}
