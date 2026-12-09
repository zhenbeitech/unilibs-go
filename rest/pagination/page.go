// Package pagination 是 REST 分页协议件（协议口径正本 = unilibs-docs
// REST_API_STANDARD.md §四.4/§四.5/§六.2/§六.3），与查询协议
// （filter/sort/ListSpec，姊妹子包 query）正交，零第三方依赖：
//
//   - offset 模式（默认）：PageQuery（请求侧 1-based，越界钳制不报错）+
//     信封门面 Of/Empty/All/Slice/MapPage + ClampPage/ClampSize
//     （信封 {data,pagination}，§四.4/§六.2）；
//   - 计数：CountResult（{"count":N}，§六.3）；
//   - cursor 模式（可选件，默认不启用）：CursorPage + CursorOf/NoCursor/
//     ParseLimit（§四.5；next_cursor 恒出网、到底显式 null，不承诺 total）；
//   - Link 头（可选叠加件，RFC 8288 Web Linking）：Links（offset 形态全套
//     first/prev/next/last）与 CursorLink（cursor 形态仅 next）。信封照常出网，
//     Link 头由出网方在 edge 自选注入；base 是当前请求完整 URL，外部地址由
//     出网方按 X-Forwarded-* 重组后传入（本包零宿主耦合）。
//
// 与 Kotlin unilibs-query 的形态映射：Pages 门面 → 本包函数（Of/All/Empty/
// Slice/Count，Go 无类静态方法，包即门面）；PageResult/PageQuery/CountResult/
// CursorPage 同名。
package pagination

import (
	"errors"
	"net/url"
	"strconv"
	"strings"
)

// 分页参数与钳制（§四.4：page 1-based 缺省 1；size 缺省 20 上限 100，越界钳制不报错）。
const (
	DefaultPage = 1
	DefaultSize = 20
	MaxSize     = 100
)

// ErrInvalidPage / ErrInvalidSize 非整数分页参数（标准 §八.6：page/size 非整数
// → 400；越界才钳制不报错——两口径分流，本哨兵只管词法非法）。
var (
	ErrInvalidPage = errors.New("page must be an integer")
	ErrInvalidSize = errors.New("size must be an integer")
)

// ParsePageQuery 从 query 参数解析 page/size 装配 PageQuery（字符串→数值的
// 协议入口，标准 §四.4/§八.6 的库侧落点——分页参数与 filter/sort 同享
// 「解析/护栏不自造形态」纪律）：空白/缺席 → 缺省 1/20；非整数 → 错误
// （恒 400 语义）；越界经 Normalize 钳制不报错。重复参数取首个。
func ParsePageQuery(values url.Values) (PageQuery, error) {
	var p PageQuery
	if raw := strings.TrimSpace(values.Get("page")); raw != "" {
		n, err := strconv.ParseInt(raw, 10, 64)
		if err != nil {
			return p, ErrInvalidPage
		}
		p.Page = n
	}
	if raw := strings.TrimSpace(values.Get("size")); raw != "" {
		n, err := strconv.ParseInt(raw, 10, 64)
		if err != nil {
			return p, ErrInvalidSize
		}
		p.Size = n
	}
	p.Normalize()
	return p, nil
}

// ClampPage 钳制页码：<1 → 1。
func ClampPage(page int64) int64 {
	if page < 1 {
		return DefaultPage
	}
	return page
}

// ClampSize 钳制页大小：<1 → 20；>100 → 100。
func ClampSize(size int64) int64 {
	if size < 1 {
		return DefaultSize
	}
	if size > MaxSize {
		return MaxSize
	}
	return size
}

// PageQuery 是列表类接口的通用分页参数（Kotlin PageQuery；1-based page + size）。
// form tag 供 gin ShouldBindQuery 绑定；JSON 字段名即请求参数名 page/size。
type PageQuery struct {
	Page int64 `form:"page" json:"page"`
	Size int64 `form:"size" json:"size"`
}

// Normalize 保证 page ≥ 1、size 落在 [1, 100]（缺省 20）；越界钳制不报错。
func (p *PageQuery) Normalize() {
	p.Page = ClampPage(p.Page)
	p.Size = ClampSize(p.Size)
}

// Offset 是当前页的 SQL 偏移量（(page-1)*size）。
func (p *PageQuery) Offset() int {
	return int((p.Page - 1) * p.Size)
}

// Pagination 是分页信封的元数据：{total, size, page, pages}（page 与请求参数
// 同名；2026-10-27 定标 current → page）。
type Pagination struct {
	Total int64 `json:"total"`
	Size  int64 `json:"size"`
	Page  int64 `json:"page"`
	Pages int64 `json:"pages"`
}

// NewPagination 按当前页（1-based）与页大小构造分页元数据，pages = ⌈total/size⌉。
func NewPagination(page, size, total int64) Pagination {
	if size < 1 {
		size = 1
	}
	return Pagination{Total: total, Size: size, Page: page, Pages: countPages(size, total)}
}

func newPagination(page, size, total int64) Pagination {
	return NewPagination(page, size, total)
}

// countPages 总页数 ⌈total/size⌉（要求 size ≥1）；total=0 → 0。
func countPages(size, total int64) int64 {
	return (total + size - 1) / size
}

// PageResult 是列表响应的唯一信封（Kotlin PageResult）：{data, pagination}。
type PageResult[T any] struct {
	Data       []T        `json:"data"`
	Pagination Pagination `json:"pagination"`
}

// Of 用分页结果装配信封（Kotlin Pages.of；参数序为 Go 惯用：页参数在前 total 在后）。
// SQL 级分页后装配；nil data 归一为 []。
func Of[T any](data []T, page, size int, total int64) *PageResult[T] {
	if data == nil {
		data = []T{}
	}
	return &PageResult[T]{Data: data, Pagination: newPagination(int64(page), int64(size), total)}
}

// Empty 是空页信封（Kotlin Pages.empty）。
func Empty[T any](page, size int) *PageResult[T] {
	return Of[T](nil, page, size, 0)
}

// All 把量级可控的完整列表包成信封（Kotlin Pages.all）：字典/父资源子列表形态，
// total=len、page=1、size=len；读取方统一走 data，不再区分 List/Page 两种形态。
func All[T any](data []T) *PageResult[T] {
	if data == nil {
		data = []T{}
	}
	return &PageResult[T]{Data: data, Pagination: newPagination(1, int64(len(data)), int64(len(data)))}
}

// Slice 内存切片分页（Kotlin Pages.slice）：全量取回后切片，适合配置集/聚合查询
// 等量级可控场景；page/size 先钳制再切片，total 恒为全量长度。
func Slice[T any](data []T, page, size int) *PageResult[T] {
	p, sz := int(ClampPage(int64(page))), int(ClampSize(int64(size)))
	from := min((p-1)*sz, len(data))
	to := min(from+sz, len(data))
	return Of(data[from:to], p, sz, int64(len(data)))
}

// MapPage 把数据行映射为新类型，分页元信息原样保留（Kotlin PageResult.map）：
// controller/service 把实体型分页结果转 DTO 型，替代手写重复装配。
func MapPage[T, R any](p *PageResult[T], transform func(T) R) *PageResult[R] {
	if p == nil {
		return nil
	}
	out := make([]R, 0, len(p.Data))
	for _, v := range p.Data {
		out = append(out, transform(v))
	}
	return &PageResult[R]{Data: out, Pagination: p.Pagination}
}
