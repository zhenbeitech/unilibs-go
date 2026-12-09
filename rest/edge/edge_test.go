package edge

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"code.zhenbei.tech/unilibs/rest"
	"code.zhenbei.tech/unilibs/rest/problem"
)

// ---- trace 接线 ----

func TestTraceMiddleware(t *testing.T) {
	var seen string
	h := Trace(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = rest.TraceIDFromContext(r.Context())
		w.WriteHeader(200)
	}))

	// 上游已带 X-Trace-Id：透传 + 注入 context + 回显
	req := httptest.NewRequest("GET", "/x", nil)
	req.Header.Set(HeaderTraceID, "upstream-42")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if seen != "upstream-42" || rec.Header().Get(HeaderTraceID) != "upstream-42" {
		t.Fatalf("passthrough: ctx=%q header=%q", seen, rec.Header().Get(HeaderTraceID))
	}

	// 无上游头：生成 32 位 hex
	req = httptest.NewRequest("GET", "/x", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	id := rec.Header().Get(HeaderTraceID)
	if len(id) != 32 || seen != id {
		t.Fatalf("generated: id=%q ctx=%q", id, seen)
	}
}

// ---- 统一错误出口（R6 单一契约：恒 problem+json）----

func TestWriteError(t *testing.T) {
	// problem.Error：按码出网，动态 Detail 覆盖码表文案，trace 头回显
	req := httptest.NewRequest("POST", "/orders", nil)
	req = req.WithContext(rest.WithTraceID(req.Context(), "req-7"))
	rec := httptest.NewRecorder()
	WriteError(rec, req, problem.New(problem.CodeConflict, "库存不足"))
	if rec.Code != 409 || rec.Header().Get("Content-Type") != "application/problem+json" {
		t.Fatalf("status/ctype: %d %q", rec.Code, rec.Header().Get("Content-Type"))
	}
	var p problem.Problem
	if err := json.Unmarshal(rec.Body.Bytes(), &p); err != nil {
		t.Fatal(err)
	}
	if p.Code != "conflict" || p.Status != 409 || p.Detail != "库存不足" {
		t.Fatalf("problem: %+v", p)
	}
	if p.TraceID != "req-7" || rec.Header().Get(HeaderTraceID) != "req-7" {
		t.Fatalf("trace: %q", p.TraceID)
	}

	// 任意 error → internal；内部错误文本不泄漏
	rec = httptest.NewRecorder()
	WriteError(rec, httptest.NewRequest("GET", "/x", nil), errors.New("secret failure"))
	if rec.Code != 500 {
		t.Fatalf("plain error must be 500, got %d", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "secret failure") {
		t.Fatalf("internal error text leaked: %s", rec.Body.String())
	}
	p = problem.Problem{}
	_ = json.Unmarshal(rec.Body.Bytes(), &p)
	if p.Code != "internal" {
		t.Fatalf("plain error code: %+v", p)
	}

	// 哨兵直用 + 跨请求无状态残留
	rec = httptest.NewRecorder()
	WriteError(rec, httptest.NewRequest("GET", "/x", nil), problem.ErrNotFound)
	if rec.Code != 404 {
		t.Fatalf("sentinel: %d", rec.Code)
	}
}

// wrapped error 链上的 problem.Error 要被识别（fmt.Errorf %w 包装）。
func TestWriteErrorUnwraps(t *testing.T) {
	wrapped := fmt.Errorf("call failed: %w", problem.ErrTooManyRequests)
	rec := httptest.NewRecorder()
	WriteError(rec, httptest.NewRequest("GET", "/x", nil), wrapped)
	if rec.Code != 429 {
		t.Fatalf("wrapped problem.Error: %d", rec.Code)
	}
}

// 入站 X-Trace-Id 硬化：超长/非法值不回显（换生成），合法形态（hex32/
// uuid/恰 64 位）透传——防注入文本进响应头与日志。
func TestTraceSanitizesInboundID(t *testing.T) {
	var seen string
	h := Trace(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = rest.TraceIDFromContext(r.Context())
		w.WriteHeader(200)
	}))
	badIDs := []string{
		strings.Repeat("x", 65),          // 超长
		strings.Repeat("h", 64) + "+",    // 恰超限且含非法字符
		"abc def",                        // 内嵌空格（TrimSpace 只剥首尾）
		"a<b>c",                          // 控制类字符
		"trace;drop table",               // 分隔符
		strings.Repeat("z", 64) + "tail", // 合法字符但超长
	}
	for _, bad := range badIDs {
		req := httptest.NewRequest("GET", "/x", nil)
		req.Header.Set(HeaderTraceID, bad)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if got := rec.Header().Get(HeaderTraceID); got == bad {
			t.Fatalf("injected trace id echoed: %q", bad)
		}
	}
	okIDs := []string{
		strings.Repeat("a", 32), // hex32（本库生成形态）
		"550e8400-e29b-41d4-a716-446655440000", // uuid
		strings.Repeat("q", 64), // 恰好上限
	}
	for _, ok := range okIDs {
		req := httptest.NewRequest("GET", "/x", nil)
		req.Header.Set(HeaderTraceID, ok)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if got := rec.Header().Get(HeaderTraceID); got != ok || seen != ok {
			t.Fatalf("valid trace id must pass through: %q (header=%q ctx=%q)", ok, got, seen)
		}
	}
}

// ---- 崩溃兜底：panic 路径也走统一出口（problem+json）----

func TestRecover(t *testing.T) {
	h := Trace(Recover(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		panic("boom")
	})))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/x", nil)) // 不得向上冒泡
	if rec.Code != 500 || rec.Header().Get("Content-Type") != "application/problem+json" {
		t.Fatalf("panic exit: %d %q", rec.Code, rec.Header().Get("Content-Type"))
	}
	var p problem.Problem
	if err := json.Unmarshal(rec.Body.Bytes(), &p); err != nil {
		t.Fatal(err)
	}
	if p.Code != "internal" || p.Status != 500 || p.Detail == "" {
		t.Fatalf("problem: %+v", p)
	}
	if rec.Header().Get(HeaderTraceID) == "" || p.TraceID == "" {
		t.Fatalf("panic path must carry trace: %s", rec.Body.String())
	}

	// 正常路径零干扰
	ok := Trace(Recover(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(201)
	})))
	rec = httptest.NewRecorder()
	ok.ServeHTTP(rec, httptest.NewRequest("GET", "/x", nil))
	if rec.Code != 201 {
		t.Fatalf("clean path: %d", rec.Code)
	}
}

// ---- 未知路径 404：problem+json（§七 原则），不是 net/http 纯文本 ----

func TestNotFound(t *testing.T) {
	rec := httptest.NewRecorder()
	NotFound(rec, httptest.NewRequest("GET", "/nope", nil))
	if rec.Code != 404 || rec.Header().Get("Content-Type") != "application/problem+json" {
		t.Fatalf("404: code=%d ctype=%q", rec.Code, rec.Header().Get("Content-Type"))
	}
	var p problem.Problem
	_ = json.Unmarshal(rec.Body.Bytes(), &p)
	if p.Code != "not_found" || p.Status != 404 {
		t.Fatalf("problem: %+v", p)
	}
}

func TestWriteMethodNotAllowed(t *testing.T) {
	rec := httptest.NewRecorder()
	WriteMethodNotAllowed(rec, httptest.NewRequest("POST", "/customers", nil), "GET", "HEAD")
	if rec.Code != 405 || rec.Header().Get("Allow") != "GET, HEAD" {
		t.Fatalf("405: code=%d allow=%q", rec.Code, rec.Header().Get("Allow"))
	}
	var p problem.Problem
	_ = json.Unmarshal(rec.Body.Bytes(), &p)
	if p.Code != "method_not_allowed" || p.Status != 405 {
		t.Fatalf("problem: %+v", p)
	}
}

// ---- 请求体绑定：解码失败 → 400 + 根因 message（§八.3/§八.6）----

func TestReadJSON(t *testing.T) {
	// 正常解码 → nil 返回
	var in struct {
		Name string `json:"name"`
	}
	req := httptest.NewRequest("POST", "/x", strings.NewReader(`{"name":"a"}`))
	if e := ReadJSON(httptest.NewRecorder(), req, &in); e != nil || in.Name != "a" {
		t.Fatalf("ok path: e=%v name=%q", e, in.Name)
	}

	// 语法错 → 400 + Go 根因文本
	req = httptest.NewRequest("POST", "/x", strings.NewReader(`{"name" x}`))
	rec := httptest.NewRecorder()
	if e := ReadJSON(rec, req, &in); e == nil || rec.Code != 400 {
		t.Fatalf("syntax: e=%v code=%d", e, rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "invalid character") {
		t.Fatalf("root cause msg: %s", rec.Body.String())
	}

	// 类型错 → 400 + 字段级根因
	req = httptest.NewRequest("POST", "/x", strings.NewReader(`{"name":1}`))
	rec = httptest.NewRecorder()
	_ = ReadJSON(rec, req, &in)
	if rec.Code != 400 || !strings.Contains(rec.Body.String(), "cannot unmarshal") {
		t.Fatalf("type error: %d %s", rec.Code, rec.Body.String())
	}

	// 截断 → 400 "request body is truncated"（Decoder 对截断流返回 ErrUnexpectedEOF）
	req = httptest.NewRequest("POST", "/x", strings.NewReader(`{"name":`))
	rec = httptest.NewRecorder()
	_ = ReadJSON(rec, req, &in)
	if rec.Code != 400 || !strings.Contains(rec.Body.String(), "request body is truncated") {
		t.Fatalf("truncated: %d %s", rec.Code, rec.Body.String())
	}

	// 空 body → 400 "request body is required"
	req = httptest.NewRequest("POST", "/x", nil)
	rec = httptest.NewRecorder()
	if e := ReadJSON(rec, req, &in); e == nil || rec.Code != 400 ||
		!strings.Contains(rec.Body.String(), "request body is required") {
		t.Fatalf("empty: e=%v %d %s", e, rec.Code, rec.Body.String())
	}

	// 超长体 → 400（默认 1 MiB 上限，MaxBytesReader）
	old := ReadJSONMaxBytes
	ReadJSONMaxBytes = 16
	defer func() { ReadJSONMaxBytes = old }()
	req = httptest.NewRequest("POST", "/x", strings.NewReader(`{"name":"0123456789abcdef0123"}`))
	rec = httptest.NewRecorder()
	if e := ReadJSON(rec, req, &in); e == nil || rec.Code != 400 ||
		!strings.Contains(rec.Body.String(), "too large") {
		t.Fatalf("too large: e=%v %d %s", e, rec.Code, rec.Body.String())
	}

	// 错误体带 trace（ReadJSON 前已有 Trace 注入的场合）+ problem+json 形态
	req = httptest.NewRequest("POST", "/x", strings.NewReader("{bad"))
	req = req.WithContext(rest.WithTraceID(req.Context(), "req-11"))
	rec = httptest.NewRecorder()
	pe := ReadJSON(rec, req, &in)
	if !strings.Contains(rec.Body.String(), `"trace_id":"req-11"`) {
		t.Fatalf("trace missing: %s", rec.Body.String())
	}
	if pe == nil || pe.Code != problem.CodeBadRequest || rec.Header().Get("Content-Type") != "application/problem+json" {
		t.Fatalf("problem shape: e=%v ctype=%q", pe, rec.Header().Get("Content-Type"))
	}
	var p problem.Problem
	_ = json.Unmarshal(rec.Body.Bytes(), &p)
	if p.Code != "bad_request" || p.Status != 400 {
		t.Fatalf("problem: %+v", p)
	}
}

// ---- 聚合域出口 ----

func TestWriteProblem(t *testing.T) {
	// 标准码 zh 缺省：状态映射 + 双语文案 + 头回显 + instance 约定
	req := httptest.NewRequest("GET", "/agg?url=x", nil)
	req = req.WithContext(rest.WithTraceID(req.Context(), "trace-9"))
	rec := httptest.NewRecorder()
	WriteProblem(rec, req, problem.CodeUpstreamTimeout)
	if rec.Code != 504 {
		t.Fatalf("status: %d", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/problem+json" {
		t.Fatalf("content-type: %q", ct)
	}
	if rec.Header().Get("Content-Language") != "zh" || rec.Header().Get(HeaderTraceID) != "trace-9" {
		t.Fatalf("headers: %q %q", rec.Header().Get("Content-Language"), rec.Header().Get(HeaderTraceID))
	}
	var p problem.Problem
	if err := json.Unmarshal(rec.Body.Bytes(), &p); err != nil {
		t.Fatal(err)
	}
	if p.Code != "upstream_timeout" || p.Type != "/errors/upstream-timeout" {
		t.Fatalf("code/type: %q %q", p.Code, p.Type)
	}
	if p.Instance != "/agg#trace-9" {
		t.Fatalf("instance: %q", p.Instance)
	}
	if p.Title == "" || p.Detail == "" {
		t.Fatalf("standard texts missing: %+v", p)
	}

	// 语言协商：?lang= 优先于头；upstream/errors/debug 选项成员
	req = httptest.NewRequest("GET", "/agg?lang=en", nil)
	req.Header.Set("Accept-Language", "zh-CN,zh;q=0.9")
	rec = httptest.NewRecorder()
	WriteProblem(rec, req, problem.CodeBadRequest,
		WithDetail("2 fields need fixing"),
		WithDebug("raw validation output"),
		WithUpstream("partner:detail", 418),
		WithFieldErrors(problem.FieldError{Pointer: "/contact_name", Code: "required", Message: "required"}),
	)
	if rec.Code != 400 || rec.Header().Get("Content-Language") != "en" {
		t.Fatalf("negotiation: %d %q", rec.Code, rec.Header().Get("Content-Language"))
	}
	var p2 problem.Problem
	_ = json.Unmarshal(rec.Body.Bytes(), &p2)
	if p2.Detail != "2 fields need fixing" || p2.Debug != "raw validation output" {
		t.Fatalf("options: %+v", p2)
	}
	if p2.Upstream == nil || p2.Upstream.HTTPStatus != 418 || p2.Upstream.Provider != "partner:detail" {
		t.Fatalf("upstream: %+v", p2.Upstream)
	}
	if len(p2.Errors) != 1 || p2.Errors[0].Pointer != "/contact_name" {
		t.Fatalf("errors[]: %+v", p2.Errors)
	}
}

// 未注册码：状态兜底 502（网关原则）、文案兜底走「永不空 detail」链。
func TestWriteProblemUnregisteredFallback(t *testing.T) {
	rec := httptest.NewRecorder()
	WriteProblem(rec, httptest.NewRequest("GET", "/agg", nil), problem.ProblemCode("never_registered"))
	if rec.Code != 502 {
		t.Fatalf("unregistered code must fall back to 502, got %d", rec.Code)
	}
	var p problem.Problem
	_ = json.Unmarshal(rec.Body.Bytes(), &p)
	if p.Title != "never_registered" || p.Detail == "" {
		t.Fatalf("fallback texts: %+v", p)
	}

	// 带 debug 的未注册码：detail 兜底取 debug
	rec = httptest.NewRecorder()
	WriteProblem(rec, httptest.NewRequest("GET", "/agg", nil), problem.ProblemCode("never_registered"), WithDebug("tech: x=y"))
	var p2 problem.Problem
	_ = json.Unmarshal(rec.Body.Bytes(), &p2)
	if p2.Detail != "tech: x=y" {
		t.Fatalf("detail fallback to debug: %q", p2.Detail)
	}
}

// ---- Link 头与 URL 重组 ----

func TestBaseURLForwarded(t *testing.T) {
	req := httptest.NewRequest("GET", "http://internal:8080/api/v1/items?page=3&size=20", nil)
	req.Header.Set("X-Forwarded-Proto", "https")
	req.Header.Set("X-Forwarded-Host", "api.example.com, lb2.example.com")
	if got := BaseURL(req); got != "https://api.example.com/api/v1/items?page=3&size=20" {
		t.Fatalf("forwarded: %q", got)
	}
	// 无转发头：回落直连形态
	req = httptest.NewRequest("GET", "http://internal:8080/items?q=a", nil)
	if got := BaseURL(req); got != "http://internal:8080/items?q=a" {
		t.Fatalf("direct: %q", got)
	}
}

func TestSetLink(t *testing.T) {
	rec := httptest.NewRecorder()
	SetLink(rec, `<https://x/y?page=2>; rel="next"`)
	if rec.Header().Get("Link") == "" {
		t.Fatal("link must be set")
	}
	rec = httptest.NewRecorder()
	SetLink(rec, "") // 空串 = 不注入
	if _, ok := rec.Header()["Link"]; ok {
		t.Fatal("empty link must not set header")
	}
}
