# unilibs-go/rest 接入指南

rest 是 zhenbei 体系 Go 服务的 **REST 协议件全家桶**（技术基建、业务无关、零第三方依赖）：
错误契约（problem+json）、列表查询（q/filter/sort）、分页信封（offset/cursor）、wire 基础件
（宽松时间/键名归一/nil 切片守卫）与统一 HTTP 出口层，全部按 unilibs REST API 标准落成库件。

**本文是 rest module 的业务方接入指南**。协议口径正本 =
unilibs REST API 标准（REST_API_STANDARD.md，独立文档仓，冲突时以正本为准）；
接入总览与版本纪律见 [README.md](../README.md)。

> **版本锚点**：本文对应 `@main` 最新形态（2026-10-27 R6：错误契约统一
> problem+json、query/pagination 并回复六包、edge 出口层新增；2026-10-28 删除批：
> APIError 及根包哨兵全删，根包错误类型零持有）。**新接入建议跟随 `@main` 或
> 最新 tag**。

```bash
go get code.zhenbei.tech/unilibs/rest@main
```

## 包结构（单 module 六包，单一版本单一 tag）

| import 路径（前缀 `…/unilibs/rest`） | 包 | 职责 |
|---|---|---|
| `rest` | 根包 | wire 基础件：`FlexTime`（宽松时间）、`SnakeKeys`/`CamelToSnake`（键名归一）、`NilSlicePaths`（nil 切片守卫）、`WithTraceID`/`TraceIDFromContext`（trace 接线，problem 信封 trace_id/instance 的地基）。**错误类型零持有**（原 `APIError` 已随 2026-10-28 删除批清除） |
| `rest/problem` | problem | **唯一错误契约**（R6，RFC 9457 problem+json）：`Problem` 信封、22 值标准码表、`Error`/哨兵（域层错误形态）、`RegisterProblem`（业务码注册）、`StatusForCode`（状态网关映射）、双语文案与语言协商 |
| `rest/pagination` | pagination | 分页协议：`ParsePageQuery`/`PageResult`/`Of·All·Empty·Slice·MapPage`（offset 模式）、`Count`（计数）、`ParseLimit`/`CursorPage`/`EncodeCursor`/`DecodeCursor`/`EnsureUniqueSortKey`（cursor 模式）、`Links`/`CursorLink`（Link 头） |
| `rest/rsql` | rsql | RSQL 文法引擎（对齐 Kotlin 家族三方 rsql-parser 的层）：`ParseTree`（全量布尔树）+ `Tree.SQL()`/`Tree.Predicate()`（SQL/内存双编译）、`FieldSpec`/`FieldKind`（字段描述符）、`ParseFilter`（Kotlin RsqlFilters 逐字同构的骨架子集）、`ParseRawQuery`（宽松 query 解析）、`RsqlValues` |
| `rest/query` | query | 列表查询协议的声明式组装（Kotlin unilibs-query 的 Go 同构体）：`ListSpec`（资源能力声明）、`ParseQuery`（→参数化 SQL）、`ParseMemoryQuery`（→内存谓词）、`ParseSorts`、`KeysetWhere`（cursor 下半截）、`Describe`（声明即文档） |
| `rest/edge` | edge | net/http 统一出口层：`Trace`/`Recover` 中间件、`ReadJSON`/`WriteJSON`、`WriteError`/`WriteProblem`（错误出口）、`NotFound`/`WriteMethodNotAllowed`、`BaseURL`/`SetLink` |

依赖单向：`query → rsql`；其余包互不依赖，可各自独立 import。rest 与 base module 互不依赖，
import rest 不会带进 base。

## 接入等级：哪些是强制项

对**有 HTTP 面**的业务服务：

| 项 | 等级 | 落点 |
|---|---|---|
| 唯一错误出口（禁止手写错误响应/分叉） | **强制** | `edge.WriteError`/`WriteProblem` + `Trace`/`Recover` 中间件 |
| 错误契约恒 problem+json、域层错误用 `problem.Error`/哨兵 | **强制** | 子包 problem；业务码 init 期 `RegisterProblem` |
| 有列表端点的服务：过滤排序走 `query`、信封走 `pagination` | **强制** | 「解析/护栏不自造形态」，信封不自造 |
| 请求体绑定 | 强烈建议 | `edge.ReadJSON`（失败自动 400 problem+json） |
| cursor 分页、Link 头、内存列表、FlexTime、SnakeKeys、NilSlicePaths | 按需 | 对应包件 |

## 请求生命周期（各件怎么串起来）

```
client
  │
  ▼
edge.Trace(mux)            X-Trace-Id 透传/生成 → context + 响应头（放最外层）
  │
  ▼
edge.Recover(mux)          panic 兜底 → 堆栈日志 + 500 problem+json
  │
  ▼
路由树（未知路径 → edge.NotFound；方法不匹配 → edge.WriteMethodNotAllowed）
  │
  ▼
handler ── 入站：edge.ReadJSON / rsql.ParseRawQuery + pagination.ParsePageQuery + query.ParseQuery
  │
  ▼
service（域层错误 return problem.New(...) / problem 哨兵）
  │
  ▼
出站：edge.WriteJSON（成功，2xx 裸对象/信封）
      edge.WriteError（任意 error → problem+json） / edge.WriteProblem（富上下文）
      edge.SetLink + pagination.Links/CursorLink（Link 头，可选）
```

## 一、最小骨架（net/http 原生形态）

edge 只依赖 net/http。任意框架的路由树实现 `http.Handler`，直接整体包一层即可：

```go
package main

import (
	"net/http"

	"code.zhenbei.tech/unilibs/rest/edge"
)

func main() {
	mux := http.NewServeMux()
	mux.HandleFunc("/", edge.NotFound) // 未知路径兜底：problem+json 404（§七）
	mux.HandleFunc("GET /api/hello", func(w http.ResponseWriter, r *http.Request) {
		edge.WriteJSON(w, http.StatusOK, map[string]string{"message": "hello"})
	})

	// Trace 最外层（500 错误体也能读回 trace），Recover 内侧
	http.ListenAndServe(":8080", edge.Trace(edge.Recover(mux)))
}
```

gin 适配壳（消费方持有）：`gin.Engine` 本身实现 `http.Handler`，
整树包一层最省事；handler 内 `c.Writer`/`c.Request` 直接传给 edge 函数：

```go
engine := gin.New()
engine.NoRoute(func(c *gin.Context) { edge.NotFound(c.Writer, c.Request) })
engine.NoMethod(func(c *gin.Context) {
	edge.WriteMethodNotAllowed(c.Writer, c.Request, "GET", "POST")
})
api := engine.Group("/api")
{
	api.GET("/hotels", h.listHotels)
	api.POST("/hotels", h.createHotel)
}
// gin 自身中间件（日志/恢复等）照常；edge.Trace 在 gin 外层接管 trace
http.ListenAndServe(addr, edge.Trace(edge.Recover(engine)))
```

## 二、错误契约接入（problem+json，R6 单一契约）

全部 HTTP 面错误响应恒 `application/problem+json`（RFC 9457）。**不要手写错误响应、
不要自造信封**——域层返回错误值，出口统一装配。

### 2.1 域层：`problem.Error` 与哨兵

```go
// 动态 detail（非空时覆盖码表目录文案）
return problem.New(problem.CodeConflict, "库存不足")

// 通用场景直用哨兵（§七/§八.4 全局码表）
return problem.ErrNotFound
return problem.ErrForbidden
return problem.ErrTooManyRequests
```

哨兵全集：`ErrBadRequest`/`ErrUnauthorized`/`ErrForbidden`/`ErrNotFound`/
`ErrMethodNotAllowed`/`ErrConflict`/`ErrLocked`/`ErrTooManyRequests`/`ErrInternal`/
`ErrNotImplemented`/`ErrServiceUnavailable`。上游故障族（`upstream_timeout` 等）无哨兵
——必配 upstream 上下文，直接走出口（§2.4）。

### 2.2 出口：`edge.WriteError`（任意 error）

handler 里把 service 返回的 error 原样交给出口，**handler 不写错误分支**：

```go
func (h *Handler) getHotel(c *gin.Context) {
	hotel, err := h.svc.GetHotel(c.Request.Context(), c.Param("id"))
	if err != nil {
		edge.WriteError(c.Writer, c.Request, err) // c.Writer 实现 http.ResponseWriter
		return
	}
	edge.WriteJSON(c.Writer, http.StatusOK, hotel)
}
```

`WriteError` 的分派规则（error 链逐层识别，`fmt.Errorf("%w")` 包装不丢）：

| error 形态 | 出网 |
|---|---|
| `*problem.Error` | 按 Code 出网（Detail 非空覆盖文案） |
| 其余任意 error | internal 500，**不泄漏内部错误文本**（排障走日志 + trace） |

### 2.3 业务码注册（init 期一次性）

业务语义的码（如「酒店未开放预订」）**不入库**——各服务 init 期注册状态映射 + 双语文案：

```go
func init() {
	problem.RegisterProblem("hotel_not_open", http.StatusConflict,
		problem.Bilingual{Zh: "酒店未开放预订", En: "hotel not open for booking"},
		problem.Bilingual{Zh: "该酒店暂未开放预订，请稍后再试", En: "the hotel is not open for booking yet, please retry later"})
}

// 域层直接引用注册码
return problem.New("hotel_not_open")
```

两级错误模型（正本 §八.10）：**系统码**（与资源无关的协议/管理/上游故障词汇）全集即
标准码表 22 值，由 unilibs 演进——业务需要新系统码提级进库、不在本地注册（本地注册的
「系统码」他服不识，即业务码）；**业务码**由各服务 `RegisterProblem` 自理。
`problem.IsSystemCode(code)` 供日志/告警分流：系统 5xx 告警值班、业务 4xx 进指标。

### 2.4 富上下文出口：`edge.WriteProblem`

upstream（聚合域区分「调用方的错」与「上游的错」）与 errors[]（表单批量校验）走这里：

```go
// 上游故障：code 选 upstream_* 故障族，第三方原始状态经 WithUpstream 透出——
// 下游 4xx 一律不透传（防把调用方前端误踢登录页）
edge.WriteProblem(w, r, problem.CodeUpstreamTimeout,
	edge.WithUpstream("partner:detail", 504))

// 表单批量校验：全量收集、不 fail-fast；pointer 是 JSON Pointer（RFC 6901），
// 指向请求体（数组动态行按下标定位）；顶层 code 管分类、errors[].code 管字段级关键词
errs := []problem.FieldError{
	{Pointer: "/contact_name", Code: "required", Message: "联系人必填"},
	{Pointer: "/hotel/address/city", Code: "required", Message: "城市必填"},
	{Pointer: "/guests/0/id_card", Code: "pattern", Message: "证件号格式不正确"},
}
edge.WriteProblem(w, r, problem.CodeBadRequest,
	edge.WithDetail("有 3 项需要修改"),   // 本地化汇总（动态 N 走 Detail 覆盖）
	edge.WithFieldErrors(errs...))
```

`WriteProblem` 自动完成：语言协商（`?lang=` > `Accept-Language` > zh）→ 双语文案 →
`StatusForCode` 状态映射 → 信封装配（`instance = 路径#trace_id`、timestamp UTC）→
恒 `application/problem+json` + 回显 `Content-Language`/`X-Trace-Id`。
可选件还有 `WithDetail`/`WithDebug`（原始技术文案，不翻译）。

### 2.5 语言与状态的两维纪律

- HTTP `status` 管传输，string `code` 管业务分类——**前端程序判断只看 code**。
- `StatusForCode` 网关映射（未注册码兜底 502）：客户端问题 400/401/404/406/422；
  上游问题 502（业务性失败）/503（不可达/限流——上游 429 不透传）/504（超时）。
- 遗留 `rest.APIError`/`rest.NewError`/根包哨兵（`rest.ErrNotFound` 等）**已删除**
  （2026-10-28 批）：不再有编译兼容适配层，存量代码必须迁移 `problem.New`/哨兵
  （对照表见「升级与破坏性变更须知」）。

## 三、列表端点接入（query + pagination，强制项）

有列表端点的服务**一律**：过滤/排序/搜索用 `query.ParseQuery`（或内存形态
`ParseMemoryQuery`），分页信封用 `pagination`——解析与护栏不自造形态、信封不自造。

### 3.1 第一步：声明 `ListSpec`（资源的查询能力，单一事实源）

```go
import (
	"code.zhenbei.tech/unilibs/rest/query"
	"code.zhenbei.tech/unilibs/rest/rsql"
)

var hotelSpec = &query.ListSpec{
	// filter selector 白名单：单列字段给 Column/Kind，组合伪字段给 Compute；
	// Ops 是算子白名单（归一码 eq/ne/in/out/contains/gt/ge/lt/le）
	Fields: map[string]rsql.FieldSpec{
		"status":     {Column: "status", Kind: rsql.KindString, Ops: []string{"eq", "ne", "in", "out"}},
		"star":       {Column: "star", Kind: rsql.KindNumber, Ops: []string{"eq", "ge", "le"}},
		"city_id":    {Column: "city_id", Kind: rsql.KindNumber, Ops: []string{"eq", "in"}},
		"created_at": {Column: "created_at", Kind: rsql.KindTime, Ops: []string{"gt", "ge", "lt", "le"}},
		"type": { // 组合伪字段示例：编译进自定义 SQL
			Kind: rsql.KindString, Ops: []string{"eq"},
			Compute: func(op string, vals []string) (string, []any, error) { /* … */ },
		},
	},
	Search:      []string{"name", "address"},               // q 命中列（LIKE %x% OR）；空 = 不支持 q
	Sortable:    map[string]string{                         // sort 白名单：selector → SQL 列
		"created_at": "created_at", "name": "name", "star": "star", "id": "id",
	},
	DefaultSort: "-created_at,-id", // 必填；selector 语法，不是 SQL 片段
	FieldNotes:  map[string]string{"star": "酒店星级 1-5"}, // 仅进 Describe 渲染
}
```

filter 文法（RSQL 子集，正本 §四.2）：`==`/`!=`/`=in=`/`=out=`/`=gt=`/`=ge=`/`=lt=`/`=le=`、
`==*x*` contains、`;` AND、`,` OR、括号分组；值含 `;` `,` `(` `)` 须引号包裹
（`name=="a;b"`）；护栏：filter ≤4096 字节、比较叶 ≤100、深度 ≤8；q ≤256 字节。
时间字面量 naive 形态（`2026-08-01`）按服务器本地时区解析，与请求体 FlexTime 同口径。

### 3.2 offset 模式端点（默认形态，gin + gorm 示例）

```go
func (h *Handler) listHotels(c *gin.Context) {
	w, r := c.Writer, c.Request

	// filter 的 AND 运算符是 ';'，客户端常以原始字符发送；r.URL.Query() 会整对
	// 丢弃含 ; 的键值对——query 参数一律从 ParseRawQuery 取
	values := rsql.ParseRawQuery(r.URL.RawQuery)

	pq, err := pagination.ParsePageQuery(values) // page/size：非整数→400，越界钳制不报错
	if err != nil {
		writeParseError(w, r, err)
		return
	}
	q, err := query.ParseQuery(values, hotelSpec)
	if err != nil {
		writeParseError(w, r, err)
		return
	}

	db := h.db.Model(&Hotel{})
	if q.Where != "" {
		db = db.Where(q.Where, q.Args...) // 参数化 ? 占位，任意 SQL 构建器可用
	}
	var total int64
	if err := db.Count(&total).Error; err != nil {
		edge.WriteError(w, r, err) // 域内错误原样出口
		return
	}
	var rows []Hotel
	if err := db.Order(q.Order).Offset(pq.Offset()).Limit(int(pq.Size)).Find(&rows).Error; err != nil {
		edge.WriteError(w, r, err)
		return
	}

	resp := pagination.MapPage(pagination.Of(rows, int(pq.Page), int(pq.Size), total), toHotelDTO)
	edge.SetLink(w, pagination.Links(edge.BaseURL(r), int(pq.Page), int(pq.Size), total)) // Link 头可选
	edge.WriteJSON(w, http.StatusOK, resp)
}
```

出网信封（§六.2，唯一形态）：

```json
{
  "data": [ … ],
  "pagination": { "total": 123, "size": 20, "page": 1, "pages": 7 }
}
```

信封门面速查：`Of`（SQL 分页后装配）/ `All`（字典/子列表全量包裹）/ `Empty` /
`Slice`（内存切片分页，越界页=空页）/ `MapPage`（实体→DTO 保留元信息）。
计数端点用 `pagination.Count(n)` → `{"count":N}`。

### 3.3 解析错误 → HTTP 的统一映射

解析层错误自带 400/500 语义，出口统一经一个小 helper（消费方各写一份即可）：

```go
// spec 配置错 → 500；其余解析错（语法/护栏/白名单/分页参数/cursor）→ 400
func writeParseError(w http.ResponseWriter, r *http.Request, err error) {
	if query.IsSpecError(err) {
		edge.WriteError(w, r, err) // 未知 error → internal(500)
		return
	}
	edge.WriteError(w, r, problem.New(problem.CodeBadRequest, err.Error()))
}
```

| 哨兵/判别 | 语义 | HTTP |
|---|---|---|
| `rsql.ErrFilterSyntax` / `rsql.ErrFilterComplex` | filter 语法错 / 超护栏 | 400 |
| `query.ErrQLong` | q 超 256 字节 | 400 |
| `pagination.ErrInvalidPage` / `ErrInvalidSize` | page/size 非整数 | 400（越界是钳制不报错） |
| `pagination.ErrInvalidCursor` | cursor 过期/非法 | 400（客户端重拉首页，不降级） |
| `query.ErrKeysetMismatch` | cursor 键序与当前排序不匹配 | 400 |
| `query.IsSpecError(err)`（`ErrBadSpec`） | ListSpec 配置错（DefaultSort 缺失/不在白名单等） | 500 |

### 3.4 cursor 模式端点（可选件：无限流/超大集合/漂移敏感场景）

请求 `limit`/`cursor`，响应 `{data, next_cursor}`（到底显式 null，不承诺 total）。
**排序键必须含唯一列兜底（MUST，如 `sort=created_at,-id`）**，库件在接线期即拦：

```go
func (h *Handler) listFeed(c *gin.Context) {
	w, r := c.Writer, c.Request
	values := rsql.ParseRawQuery(r.URL.RawQuery)
	limit := 20 // 缺省与 size 同口径，ParseLimit 钳制 [1,100]
	if v := values.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			writeParseError(w, r, pagination.ErrInvalidSize) // 非整数 limit → 400
			return
		}
		limit = n
	}
	limit = pagination.ParseLimit(limit)

	q, err := query.ParseQuery(values, feedSpec)
	if err != nil {
		writeParseError(w, r, err)
		return
	}
	// 唯一列兜底守卫：并列键翻页会丢/重记录
	sels := make([]string, len(q.Sorts))
	for i, s := range q.Sorts {
		sels[i] = s.Selector
	}
	if err := pagination.EnsureUniqueSortKey(sels, "id"); err != nil {
		edge.WriteError(w, r, problem.New(problem.CodeBadRequest, err.Error()))
		return
	}

	if cur := values.Get("cursor"); cur != "" {
		keys, err := pagination.DecodeCursor(cur) // 一切失败归一 ErrInvalidCursor
		if err != nil {
			writeParseError(w, r, err)
			return
		}
		// 解码回读：数值是 float64、时间是字符串——按键型重定型
		keys[1] = int64(keys[1].(float64))
		kw, kargs, err := query.KeysetWhere(q.Sorts, feedSpec.Sortable, keys)
		if err != nil {
			writeParseError(w, r, err)
			return
		}
		if q.Where != "" { // 与 filter 组合：(keyset) AND (filter)
			q.Where = "(" + kw + ") AND (" + q.Where + ")"
		} else {
			q.Where = kw
		}
		q.Args = append(kargs, q.Args...)
	}

	db := h.db.Model(&FeedItem{})
	if q.Where != "" {
		db = db.Where(q.Where, q.Args...)
	}
	rows := make([]FeedItem, 0, limit+1) // 多取一行探测到底
	db.Order(q.Order).Limit(limit + 1).Find(&rows)

	next := pagination.NoCursor()
	if len(rows) > limit {
		last := rows[limit-1]
		rows = rows[:limit]
		if s, err := pagination.EncodeCursor([]any{last.CreatedAt, last.ID}); err == nil {
			next = &s
		}
	}
	nextVal := "" // Link 头只在还有下一页时注入
	if next != nil {
		nextVal = *next
	}
	edge.SetLink(w, pagination.CursorLink(edge.BaseURL(r), nextVal)) // 仅 rel="next"
	edge.WriteJSON(w, http.StatusOK, pagination.CursorOf(rows, next))
}
```

注意：唯一列兜底列应 NOT NULL（SQL 三值逻辑下 NULL 行不参与 keyset 匹配）；
启用端点在 `ListSpec.CursorMode: true` 声明，`Describe` 会渲染进文档。

### 3.5 内存列表（无 DB 清单：能力发现/注册表/字典）

同一份 ListSpec、同一套方言与护栏，编译目标是谓词而非 SQL。内存形态下
`Search`/`Sortable` 的值按 selector 名经 get 取值（Fields 的 Column 不用）；
`Compute` 伪字段不支持内存过滤，filter 引用即 400：

```go
var registrySpec = &query.ListSpec{
	Fields: map[string]rsql.FieldSpec{
		"type": {Kind: rsql.KindString, Ops: []string{"eq", "in"}},
	},
	Search:      []string{"name"},
	Sortable:    map[string]string{"name": "name", "type": "type"},
	DefaultSort: "name",
}

func listConnectors(w http.ResponseWriter, r *http.Request) {
	values := rsql.ParseRawQuery(r.URL.RawQuery)
	mq, err := query.ParseMemoryQuery(values, registrySpec)
	if err != nil {
		writeParseError(w, r, err)
		return
	}

	all := registry.All() // []Connector
	value := func(c Connector, sel string) any {
		switch sel {
		case "name":
			return c.Name
		case "type":
			return c.Type
		}
		return nil // 缺值不命中任何条件（对齐 SQL NULL）
	}
	query.SortMemory(all, mq.Sort, value)

	var out []Connector
	for _, c := range all {
		if mq.Accepts(func(sel string) any { return value(c, sel) }) {
			out = append(out, c)
		}
	}
	pq, _ := pagination.ParsePageQuery(values)
	edge.WriteJSON(w, http.StatusOK, pagination.Slice(out, int(pq.Page), int(pq.Size)))
}
```

### 3.6 声明即文档：`Describe()`

`ListSpec.Describe()` 把 spec 渲染成可直接粘进 OpenAPI description 的三件套
（q 命中字段、filter selector×算子白名单 + FieldNotes、排序白名单与默认排序）
+ 分页模式标注。确定性输出，消灭手写文档与声明漂移：

```go
// OpenAPI/Swagger 装配处
doc := hotelSpec.Describe()
// 查询协议：q=搜索（自由文本），filter=RSQL 子集过滤（AND 用 ;、OR 用 ,、括号分组），sort=排序（- 前缀降序）。
// 分页：offset 模式（page/size，1-based，size 缺省 20 上限 100、越界钳制不报错）。
// q 命中字段：address、name。
// filter 可用 selector 与算子（未知 selector 或违禁算子 → 400）：
//   - city_id：==、=in=
//   - created_at：=gt=、=ge=、=lt=、=le=
//   …
// sort 可用字段：created_at、id、name、star；默认排序：-created_at,-id。
```

### 3.7 手写 adapter 场景：`rsql.ParseFilter`

需要 Kotlin `RsqlFilters.Visitor` 逐字同构形态（iam 风格 fail-closed 骨架子集：顶层 AND、
同字段 ==/=in= OR 归约为一次 =in= 回调、跨字段 OR 拒绝）时用 `rsql.ParseFilter(filter, visitor)`，
白名单自理；取值集用 `rsql.RsqlValues[T]{Include, Exclude}`（去重保序 `Merge`）。
一般业务列表**优先走声明式 `query.ParseQuery`**，手写 adapter 仅存量直译场景。

## 四、wire 基础件（根包）

### 4.1 宽松时间 `FlexTime`（§五.4）

请求体时间字段的多布局反序列化：`2026-08-01T00:00:00Z` / `+08:00` 带偏移 /
无时区日期时间 / 纯日期（naive 按服务器本地时区）；**序列化出网是本地时区 naive 形态**
`2026-08-01T00:00:00`（带偏移入网值先归一到本地墙钟）：

```go
type CreateHotelRequest struct {
	Name    string        `json:"name"`
	CheckIn rest.FlexTime `json:"check_in"`
}
// 存储侧取指针（零值 → nil）
db.Create(&Hotel{CheckIn: req.CheckIn.TimePtr()})
```

### 4.2 键名归一 `SnakeKeys` / `CamelToSnake`（§五.3）

转发型服务在出口对上游 camelCase 载荷自动归一，配合
`json.Decoder.UseNumber` 保大整数精度：

```go
var payload map[string]any
dec := json.NewDecoder(resp.Body)
dec.UseNumber()
_ = dec.Decode(&payload)
normalized := rest.SnakeKeys(payload).(map[string]any) // 新树、幂等、冲突组不静默合并
```

### 4.3 nil 切片守卫 `NilSlicePaths`（「集合字段恒为 []、不出 null」）

分页信封已内建归一（`Of`/`All`/`CursorOf` 对 nil data 归一 `[]`）；**信封之外**的
契约 struct 用守卫测试锁形态：

```go
func TestHotelDTOContract(t *testing.T) {
	if got := rest.NilSlicePaths(HotelDTO{}); len(got) != 0 {
		t.Fatalf("响应会出现 null 集合字段（wire 名）: %v", got)
	}
}
```

`json:"-"`/未导出/Marshaler 自管/`[]byte`/nil 指针与 nil map 不报（对象字段允许 null）。

## 五、请求体绑定与出口细节

- `edge.ReadJSON(w, r, &req)`：失败**已代写** 400 problem+json（根因 message 落 debug），
  返回非 nil 即 return；空体/截断有专属文案；不校验 Content-Type、不拒未知字段
  （§一.1 兼容演进）；默认上限 1 MiB，调 `edge.ReadJSONMaxBytes`。
- `edge.Trace`：上游 `X-Trace-Id` 合法（≤64 字节、`[0-9A-Za-z._-]`）则透传否则生成；
  入站非法值**换生成不回显**（防注入）。放最外层。
- `edge.Recover`：panic → slog 堆栈日志（带 trace）+ 500 problem+json。
- `edge.BaseURL(r)`：按 `X-Forwarded-Proto/Host` 重组外部 URL，喂 `pagination.Links`/
  `CursorLink` 当 base；`edge.SetLink` 空串不注入。
- 成功响应 = 2xx + 裸对象/信封，无成功包装；错误表示不参与内容协商（恒 problem+json）。

## 六、升级与破坏性变更须知（@main，R6 批次 2026-10-27）

新接入者从零按本文走即可；**存量服务升级 @main 需同批迁移**：

1. **错误 wire 变更**（R6，2026-10-27）：全部错误响应 `{code:int,msg}` →
   problem+json 信封。前端错误拦截器同批改读 problem 形态（`code` 是 string，
   程序判断唯一依据）。
2. **APIError 全删**（删除批，2026-10-28）：`rest.APIError`/`rest.NewError`/
   `rest.NewErrorWithTrace`/`rest.AsAPIError` 与根包哨兵十二值移除，引用它们的
   代码编译即断。迁移对照：

   | 旧写法（已删） | 新写法 |
   |---|---|
   | `rest.NewError(404, "resource not found")` | `problem.New(problem.CodeNotFound, "resource not found")` |
   | `rest.ErrNotFound`（根包哨兵） | `problem.ErrNotFound`（problem 包哨兵，同名对应） |
   | `rest.NewErrorWithTrace(ctx, …)` | 不再需要——trace 由 `edge.Trace` 入口注入，出口自动携带 `trace_id` |
   | `rest.AsAPIError(err)` | 不再需要——`edge.WriteError` 统一分派（problem / internal） |

   trace 接线 `rest.WithTraceID`/`rest.TraceIDFromContext` 保留（拆至根包
   trace.go，签名与行为不变）。wire 无额外变化——R6 起 wire 已恒 problem+json。
3. **FlexTime 出网变更**：RFC3339 带偏移 → 本地时区 naive（客户端按 naive 解析；
   未迁移面表现为时间串多出 `+08:00`/`Z` 后缀）。
4. **rsql 时间字面量**：naive 形态改按服务器本地时区解析（原 UTC）——修正性破坏。
5. **数值字面量收紧十进制**：`NaN`/`Inf`/hex-float 词法即 400。

日常升级一条命令：`go get code.zhenbei.tech/unilibs/rest@main`（伪版本钉版、可复现可回退）；
本地调试本仓源码在 go.mod 加**不提交**的 replace 指向本地 clone。详见
[README.md](../README.md)。

## 七、接入检查清单

- [ ] `go get code.zhenbei.tech/unilibs/rest@main`
- [ ] 出口：`edge.Trace(edge.Recover(<路由树>))` 整树包裹；未知路径接 `edge.NotFound`；
      405 接 `edge.WriteMethodNotAllowed`
- [ ] 错误：域层只用 `problem.New`/哨兵/注册码；HTTP 面**零手写错误响应**；
      业务码 init 期 `RegisterProblem`（状态 + 双语文案齐给）
- [ ] 请求体：`edge.ReadJSON` 绑定，失败即 return
- [ ] 列表端点：`ListSpec` 声明（DefaultSort 必填）→ `rsql.ParseRawQuery` 取参 →
      `ParsePageQuery` + `ParseQuery` → gorm → `pagination.Of`/`MapPage` 信封；
      解析错误经 `writeParseError` 映射
- [ ] cursor 端点（如启用）：`EnsureUniqueSortKey` 守卫 + `DecodeCursor`（重定型）+
      `KeysetWhere` + `EncodeCursor`（末行取键）+ `CursorOf`
- [ ] 契约守卫测试：`len(rest.NilSlicePaths(DTO{})) == 0`
- [ ] OpenAPI description 用 `spec.Describe()` 渲染，不手写
- [ ] 团队读过正本 §四（查询）/§五（wire）/§七（状态码）/§八（错误）对应章节

## 常见误用

- ❌ handler 里 `c.JSON(400, gin.H{"error": …})` / `ShouldBindQuery` 失败手写 400
  ——分叉出第二套错误形态；✅ 一律 `edge.WriteError`/`WriteProblem`。
- ❌ `r.URL.Query()` 取含 `;` 的 filter——整对被 net/url 丢弃；✅ `rsql.ParseRawQuery(r.URL.RawQuery)`。
- ❌ 自造分页信封（`{items,total}` / 元数据叫 `current`）——✅ 唯一信封
  `{data,pagination{total,size,page,pages}}`。
- ❌ 透传上游 4xx 给调用方（前端误踢登录页）——✅ `upstream_*` 故障族 +
  `WithUpstream` 透出原始状态。
- ❌ 本地注册「系统码」（如自造 `param_illegal`）——✅ 系统码提级进 unilibs，
  本地只注册业务码。
- ❌ cursor 排序不带唯一列兜底直接翻页（丢/重记录）——✅ `EnsureUniqueSortKey` 接线期即拦。
- ❌ 引用 `rest.APIError`/`rest.NewError`/根包哨兵（`rest.ErrNotFound` 等）——
  已删，编译即断；✅ `problem.New`/`problem` 包哨兵。
