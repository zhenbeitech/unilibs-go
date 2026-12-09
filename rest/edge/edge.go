// Package edge 是 REST 服务的 net/http 统一出口层（标准 §八.1「业务异常 →
// HTTP 响应唯一出口、禁止分叉」的库侧落点）：trace 接线、统一错误出口
// （problem+json，§八.2/§八.10，R6 单一契约——原 APIError 适配层已随
// 2026-10-28 删除批清除）、405 出口（§七——Go 无框架自动 405，须显式写）、
// Link 头注入（§四.4）与 X-Forwarded-* URL 重组。零第三方依赖：只依赖
// net/http，gin/echo 等路由框架的适配壳由消费方持有（gin handler 里调
// edge.WriteError(w, c.Request, err) 即完成接线）。
//
// 分工：根包/子包 problem 只出契约形状与纯函数，本包把它们装配到 HTTP 边界
// ——状态映射（StatusForCode）、语言协商（?lang= > Accept-Language）、
// 头回显（Content-Language/X-Trace-Id）、instance 约定（路径#trace_id）都在
// 这里一次做对，消费方不再各自手写出口。
package edge

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"runtime/debug"
	"strings"
	"time"

	"code.zhenbei.tech/unilibs/rest"
	"code.zhenbei.tech/unilibs/rest/problem"
)

// HeaderTraceID 是贯穿两域的请求追踪头（聚合域契约 §八.10：响应必带）。
const HeaderTraceID = "X-Trace-Id"

// QueryLang 是语言协商的显式 query 参数名（?lang=en，优先于 Accept-Language）。
const QueryLang = "lang"

// NewTraceID 生成 32 位十六进制请求 id（crypto/rand，16 字节）。
func NewTraceID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		// crypto/rand 失败极罕见（系统熵源不可用），退时间戳保证恒有值
		return fmt.Sprintf("%016x", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}

// maxTraceIDLen 上游 X-Trace-Id 的接受上限：本库生成的 trace id 是 32 位
// hex，等价短标识（uuid 36 位）也远小于 64。超长或含非可见字符的入站值
// 一律换生成——防把任意注入文本回显进响应头与日志。
const maxTraceIDLen = 64

// validTraceID 校验入站 trace id：非空、≤64 字节、仅限 [0-9A-Za-z._-]
// （覆盖 hex32 / uuid；空格与控制字符非法——TrimSpace 后内嵌空白仍会拒）。
func validTraceID(id string) bool {
	if id == "" || len(id) > maxTraceIDLen {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		switch {
		case c >= '0' && c <= '9', c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z',
			c == '-', c == '_', c == '.':
		default:
			return false
		}
	}
	return true
}

// Trace 是请求入口中间件：上游已带 X-Trace-Id 且形态合法则透传，否则
// 生成；统一注入 context（rest.WithTraceID——WriteError/WriteProblem 出口
// 从这里读回）并回写响应头。放最外层，让下游所有出口共享同一 trace。
func Trace(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := strings.TrimSpace(r.Header.Get(HeaderTraceID))
		if !validTraceID(id) {
			id = NewTraceID() // 超长/非法入站值不回显，换生成
		}
		w.Header().Set(HeaderTraceID, id)
		next.ServeHTTP(w, r.WithContext(rest.WithTraceID(r.Context(), id)))
	})
}

// Recover 是崩溃兜底中间件（标准 §八.1 唯一出口原则在 panic 路径的落点）：
// Go 的 net/http 遇 handler panic 直接断连（客户端连状态码都收不到）、gin
// 默认 Recovery 只出空 body 500——错误体契约恰在最需要兜底的路径失效。
// recover 后打堆栈日志并把响应归一为 500 problem+json（R6 单一契约）。
// 放 Trace 内侧接线（Trace(Recover(mux))），500 错误体也能读回 trace；
// 响应已部分写出后才 panic 的场合 HTTP 语义下无法再补错误体，只保证留痕。
func Recover(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if v := recover(); v != nil {
				slog.Error("edge: panic recovered",
					"panic", v, "method", r.Method, "url", r.URL.Path,
					"trace_id", rest.TraceIDFromContext(r.Context()),
					"stack", string(debug.Stack()))
				WriteProblem(w, r, problem.CodeInternal)
			}
		}()
		next.ServeHTTP(w, r)
	})
}

// WriteJSON 写成功响应（标准 §六：成功 = 2xx + 裸对象/信封，无成功包装）。
func WriteJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// WriteError 是任意 error 的统一错误出口（R6 单一契约：恒 problem+json，
// 与 WriteProblem 同一信封，区别只在入参形态——本件吃 Go error）：
//   - *problem.Error → 按码出网（Detail 非空时覆盖码表文案）；
//   - 其余 error → internal（不泄漏内部错误文本，排障走日志 + trace）。
//
// 富上下文（upstream/errors）直接走 WriteProblem + 选项。
func WriteError(w http.ResponseWriter, r *http.Request, err error) {
	var pe *problem.Error
	if errors.As(err, &pe) {
		WriteProblem(w, r, pe.Code, WithDetail(pe.Detail))
		return
	}
	WriteProblem(w, r, problem.CodeInternal)
}

// WriteMethodNotAllowed 写 405（标准 §七）：带 Allow 头（RFC 9110 §10.2.2
// 服务端 MUST 声明支持的方法集），错误体走 problem+json 出口。
func WriteMethodNotAllowed(w http.ResponseWriter, r *http.Request, allow ...string) {
	w.Header().Set("Allow", strings.Join(allow, ", "))
	WriteProblem(w, r, problem.CodeMethodNotAllowed)
}

// NotFound 是未知路径的 404 出口（标准 §七 原则「4xx = 客户端问题且必须带
// 可消费的 JSON 错误体」：net/http 默认写纯文本 "404 page not found"，违反
// 该原则）。problem+json 形态；消费方接线到路由树的兜底位：
// mux.HandleFunc("/", edge.NotFound) 或 gin NoRoute。
func NotFound(w http.ResponseWriter, r *http.Request) {
	WriteProblem(w, r, problem.CodeNotFound)
}

// ReadJSONMaxBytes 是 ReadJSON 的请求体大小上限（默认 1 MiB：JSON 业务体
// 用不到更大，文件上传走 multipart 不经此件；超限读出 400，防超长体撑爆
// 内存）。需要更大体的端点按需上调或自行解码。
var ReadJSONMaxBytes int64 = 1 << 20

// ReadJSON 是请求体 JSON 绑定入口（标准 §八.3/§八.6：反序列化失败 → 400 +
// 根因 message——Go 的 json 错误单层无链，其文本即根因，对齐「根因链上第一
// 条非空 message」在 Go 的形态）：失败已代写 400 problem+json（根因落
// debug，含 trace），返回非 nil *problem.Error（Detail 携根因文本，供调用方
// 记日志/分支），调用方直接 return——
//
//	if e := edge.ReadJSON(w, r, &req); e != nil {
//		return
//	}
//
// 口径：空 body → "request body is required"；截断 → "request body is
// truncated"；语法/类型错 → Go 原始错误文本。不校验 Content-Type（缺头误杀
// 面大于收益，网关层自理）；不拒未知字段（§一.1 兼容演进只增不删：新客户端
// 发新字段不打断旧服务）；单次 Decode 不查尾随杂讯——需要更严的端点自行解码。
func ReadJSON(w http.ResponseWriter, r *http.Request, v any) *problem.Error {
	err := json.NewDecoder(http.MaxBytesReader(w, r.Body, ReadJSONMaxBytes)).Decode(v)
	if err == nil {
		return nil
	}
	msg := decodeErrMsg(err)
	WriteProblem(w, r, problem.CodeBadRequest, WithDebug(msg))
	return problem.New(problem.CodeBadRequest, msg)
}

// decodeErrMsg 空体是缺参语义、截断单列一句，其余用根因原文。
func decodeErrMsg(err error) string {
	if errors.Is(err, io.EOF) {
		return "request body is required"
	}
	if errors.Is(err, io.ErrUnexpectedEOF) {
		return "request body is truncated"
	}
	return err.Error()
}

// ---- 聚合域出口（problem+json，标准 §八.10）----

// ProblemOption 是 WriteProblem 的可选成员装配器。
type ProblemOption func(*problem.Problem)

// WithDetail 覆盖用户可行动提示（本地化文案由调用方按协商结果自持时用；
// 标准目录文案已随语言协商就位，通常只在需要动态内容时覆盖，如「有 N 项需要修改」）。
func WithDetail(detail string) ProblemOption {
	return func(p *problem.Problem) {
		if detail != "" {
			p.Detail = detail
		}
	}
}

// WithDebug 附原始技术文案（不翻译，排障对账）。
func WithDebug(debug string) ProblemOption {
	return func(p *problem.Problem) { p.Debug = debug }
}

// WithUpstream 附下游外部服务上下文（第三方原始状态经 upstream.http_status
// 透出，不占用响应状态位——下游 4xx 一律不透传）。
func WithUpstream(provider string, httpStatus int) ProblemOption {
	return func(p *problem.Problem) {
		p.Upstream = &problem.UpstreamInfo{Provider: provider, HTTPStatus: httpStatus}
	}
}

// WithFieldErrors 附字段级校验明细（errors[]，JSON Pointer 批量语义：校验层
// 全量收集不 fail-fast）。
func WithFieldErrors(errs ...problem.FieldError) ProblemOption {
	return func(p *problem.Problem) {
		if len(errs) > 0 {
			p.Errors = append(p.Errors, errs...)
		}
	}
}

// WriteProblem 是聚合域统一错误出口（标准 §八.10）：语言协商（?lang= >
// Accept-Language > zh）→ 标准码表双语文案 → 状态网关映射（StatusForCode，
// 业务注册码优先）→ 装配信封（instance = 路径#trace_id、timestamp UTC）→
// 回显 Content-Language 与 X-Trace-Id。错误表示不参与内容协商：恒
// application/problem+json（RFC 9110 §12.5.1）。未注册码的文案兜底走
// 「永不空 detail」契约：debug > title > code 字面量。
func WriteProblem(w http.ResponseWriter, r *http.Request, code problem.ProblemCode, opts ...ProblemOption) {
	lang := problem.NegotiateLang(r.URL.Query().Get(QueryLang), r.Header.Get("Accept-Language"))
	traceID := rest.TraceIDFromContext(r.Context())
	p := &problem.Problem{
		Type:      problem.TypeOf(code),
		Title:     problem.ProblemTitle(code, lang),
		Status:    problem.StatusForCode(code),
		Detail:    problem.ProblemDetail(code, lang),
		Instance:  r.URL.Path,
		Code:      string(code),
		Timestamp: time.Now().UTC(),
	}
	if traceID != "" {
		p.TraceID = traceID
		p.Instance += "#" + traceID
	}
	for _, opt := range opts {
		if opt != nil {
			opt(p)
		}
	}
	if p.Title == "" {
		p.Title = string(code)
	}
	if p.Detail == "" {
		switch {
		case p.Debug != "":
			p.Detail = p.Debug
		case p.Title != "":
			p.Detail = p.Title
		default:
			p.Detail = string(code)
		}
	}
	w.Header().Set("Content-Type", "application/problem+json")
	w.Header().Set("Content-Language", string(lang))
	if traceID != "" {
		w.Header().Set(HeaderTraceID, traceID)
	}
	w.WriteHeader(p.Status)
	_ = json.NewEncoder(w).Encode(p)
}

// ---- Link 头与 URL 重组（标准 §四.4；配 pagination.Links/CursorLink）----

// BaseURL 重组当前请求的完整 URL（路径 + 既有 query），喂给
// pagination.Links / CursorLink 当 base。反代后外部地址按 X-Forwarded-Proto /
// X-Forwarded-Host 优先（多值取首个），无头回落 r.TLS/r.Host——库侧协议件
// 零宿主耦合，重组职责在本出口层。
func BaseURL(r *http.Request) string {
	scheme := firstForwarded(r.Header.Get("X-Forwarded-Proto"))
	if scheme == "" {
		if r.TLS != nil {
			scheme = "https"
		} else {
			scheme = "http"
		}
	}
	host := firstForwarded(r.Header.Get("X-Forwarded-Host"))
	if host == "" {
		host = r.Host
	}
	if host == "" {
		return ""
	}
	return scheme + "://" + host + r.URL.RequestURI()
}

// SetLink 注入 Link 头（RFC 8288 可选叠加件；空串 = 不注入，与
// pagination.Links 的空串语义对齐）。
func SetLink(w http.ResponseWriter, link string) {
	if link != "" {
		w.Header().Set("Link", link)
	}
}

// firstForwarded 取 X-Forwarded-* 多值头（逗号并列）的首个非空段。
func firstForwarded(header string) string {
	if header == "" {
		return ""
	}
	first, _, _ := strings.Cut(header, ",")
	return strings.TrimSpace(first)
}
