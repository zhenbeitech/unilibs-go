package pagination

// Link 头生成（RFC 8288 Web Linking，前身 RFC 5988；REST 标准 §四.4 可选
// 叠加件）：信封照常出网，Link 头由出网方在 edge 自选注入——客户端可免拼
// URL 直接沿 rel 导航。本包零宿主耦合：base 必须是当前请求的完整 URL（含
// 既有 query；其中的 page/size（或 cursor）参数被替换，其余参数原样保留、
// 键序按编码规范重排），外部地址由出网方按 X-Forwarded-* 重组后传入。

import (
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

// Links 生成 offset 形态的 Link 头值：rel 全套 first/prev/next/last（顺序
// 即导航序），各 rel 仅在目标页存在且 ≠ 当前页时输出——首页无 first/prev、
// 末页无 next/last；单页结果、total ≤ 0、page 越界或 base 非法 → 空串
// （= 不注入）。
func Links(base string, page, size int, total int64) string {
	pages := countPages(int64(size), total)
	if pages <= 1 || page < 1 || int64(page) > pages {
		return ""
	}
	u, err := url.Parse(base)
	if err != nil {
		return ""
	}
	link := func(rel string, target int) string {
		q := u.Query()
		q.Set("page", strconv.Itoa(target))
		q.Set("size", strconv.Itoa(size))
		v := *u
		v.RawQuery = q.Encode()
		return fmt.Sprintf("<%s>; rel=%q", v.String(), rel)
	}
	var parts []string
	if page != 1 {
		parts = append(parts, link("first", 1), link("prev", page-1))
	}
	if int64(page) != pages {
		parts = append(parts, link("next", page+1), link("last", int(pages)))
	}
	return strings.Join(parts, ", ")
}

// CursorLink 生成 cursor 形态的 Link 头值（仅 rel="next"——游标无
// first/prev/last 语义，历史向导航由客户端自理）；nextCursor 为空（已到底）
// 或 base 非法 → 空串（= 不注入）。
func CursorLink(base, nextCursor string) string {
	if nextCursor == "" {
		return ""
	}
	u, err := url.Parse(base)
	if err != nil {
		return ""
	}
	q := u.Query()
	q.Set("cursor", nextCursor)
	u.RawQuery = q.Encode()
	return fmt.Sprintf("<%s>; rel=%q", u.String(), "next")
}
