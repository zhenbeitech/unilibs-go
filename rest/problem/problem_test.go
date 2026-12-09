package problem

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestNegotiateLang(t *testing.T) {
	cases := []struct {
		name   string
		param  string
		header string
		want   Lang
	}{
		{"参数优先于头", "en", "zh-CN,zh;q=0.9", LangEn},
		{"头兜底（浏览器形态）", "", "zh-CN,zh;q=0.9,en;q=0.8", LangZh},
		{"头取权重最高的可识别标签", "", "fr-FR,fr;q=0.9,en-US;q=0.8", LangEn},
		{"头带 q 权重段剥除", "", "en-US;q=0.9", LangEn},
		{"q 权重定序（非首现优先）", "", "en;q=0.3,zh;q=0.9", LangZh},
		{"q 缺省 1.0 高于显式低权重", "", "en;q=0.9,zh-CN", LangZh},
		{"q=0 视为不可接受", "", "zh;q=0,en", LangEn},
		{"非法 q 忽略该条", "", "en;q=abc,zh", LangZh},
		{"大写 Q 同权", "", "en;Q=0.8", LangEn},
		{"同权重保持首现序", "", "en,zh", LangEn},
		{"通配符落缺省", "", "*", LangZh},
		{"zh 前缀族", "", "zh-Hant", LangZh},
		{"两者皆缺落 zh", "", "", LangZh},
		{"非法参数顺延头", "fr", "en-GB", LangEn},
		{"全部非法落 zh", "fr", "fr-FR,de", LangZh},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := NegotiateLang(tc.param, tc.header); got != tc.want {
				t.Fatalf("NegotiateLang(%q, %q) = %q, want %q", tc.param, tc.header, got, tc.want)
			}
		})
	}
}

func TestStatusForCode(t *testing.T) {
	cases := []struct {
		code ProblemCode
		want int
	}{
		{CodeBadRequest, 400},
		{CodeParamMissing, 400},
		{CodeUnsupportedURL, 422},
		{CodeUnauthorized, 401},
		{CodeForbidden, 403},
		{CodeNotFound, 404},
		{CodeMethodNotAllowed, 405},
		{CodeConflict, 409},
		{CodeLocked, 423},
		{CodeTooManyRequests, 429},
		{CodeNotAcceptable, 406},
		{CodeInternal, 500},
		{CodeNotImplemented, 501},
		{CodeSkeletonNotWired, 501},
		{CodeServiceUnavailable, 503},
		{CodeUpstreamNotFound, 502},
		{CodeUpstreamAuth, 502},
		{CodeUpstreamAntiBot, 502},
		{CodeUpstreamError, 502},
		{CodeUpstreamUnavailable, 503},
		{CodeUpstreamRateLimited, 503},
		{CodeUpstreamTimeout, 504},
		{"service_specific", 502}, // 未知码兜底 502（网关原则：不可判别按上游失败处理）
	}
	for _, tc := range cases {
		if got := StatusForCode(tc.code); got != tc.want {
			t.Errorf("StatusForCode(%q) = %d, want %d", tc.code, got, tc.want)
		}
	}
}

func TestDefaultCodeForStatus(t *testing.T) {
	cases := []struct {
		status int
		want   ProblemCode
	}{
		{400, CodeBadRequest},
		{401, CodeUnauthorized},
		{403, CodeForbidden},
		{404, CodeNotFound},
		{405, CodeMethodNotAllowed},
		{409, CodeConflict},
		{423, CodeLocked},
		{429, CodeTooManyRequests},
		{406, CodeNotAcceptable},
		{422, CodeUnsupportedURL},
		{500, CodeInternal},
		{501, CodeSkeletonNotWired},
		{502, CodeUpstreamError},
		{503, CodeUpstreamUnavailable},
		{504, CodeUpstreamTimeout},
		{418, CodeInternal}, // 未知状态兜底 internal
	}
	for _, tc := range cases {
		if got := DefaultCodeForStatus(tc.status); got != tc.want {
			t.Errorf("DefaultCodeForStatus(%d) = %q, want %q", tc.status, got, tc.want)
		}
	}
}

// 全部标准码经 StatusForCode → DefaultCodeForStatus 往返必须回到自身
// （两映射互逆是 writeError 薄壳「按状态落缺省码」正确性的前提；502/503 桶内
// 多码共用一状态，往返收敛到桶代表，是预期行为）。
func TestStatusCodeMappingsRoundTrip(t *testing.T) {
	representative := map[int]ProblemCode{
		400: CodeBadRequest, 401: CodeUnauthorized, 403: CodeForbidden,
		404: CodeNotFound, 405: CodeMethodNotAllowed, 409: CodeConflict,
		423: CodeLocked, 429: CodeTooManyRequests,
		406: CodeNotAcceptable, 422: CodeUnsupportedURL, 500: CodeInternal,
		501: CodeSkeletonNotWired, 502: CodeUpstreamError,
		503: CodeUpstreamUnavailable, 504: CodeUpstreamTimeout,
	}
	for _, code := range []ProblemCode{
		CodeBadRequest, CodeUnsupportedURL, CodeUnauthorized, CodeForbidden,
		CodeNotFound, CodeMethodNotAllowed, CodeConflict, CodeLocked,
		CodeTooManyRequests, CodeNotAcceptable, CodeInternal, CodeNotImplemented,
		CodeServiceUnavailable, CodeSkeletonNotWired, CodeParamMissing,
		CodeUpstreamNotFound, CodeUpstreamAuth, CodeUpstreamAntiBot,
		CodeUpstreamRateLimited, CodeUpstreamTimeout, CodeUpstreamUnavailable,
		CodeUpstreamError,
	} {
		status := StatusForCode(code)
		if status < 400 || status > 599 {
			t.Errorf("%q 映射出非法状态 %d", code, status)
		}
		if back := DefaultCodeForStatus(status); back != representative[status] {
			t.Errorf("%q 往返落 %q，want 桶代表 %q", code, back, representative[status])
		}
	}
}

func TestTypeOf(t *testing.T) {
	if got := TypeOf(CodeUnsupportedURL); got != "/errors/unsupported-url" {
		t.Fatalf("TypeOf = %q", got)
	}
	if got := TypeOf(ProblemCode("multi_word_code")); got != "/errors/multi-word-code" {
		t.Fatalf("TypeOf = %q", got)
	}
}

func TestProblemTexts(t *testing.T) {
	defer resetProblemRegistry() // 覆盖标准码文案，用后复位避免跨用例泄漏
	if ProblemTitle(CodeBadRequest, LangZh) == "" || ProblemDetail(CodeBadRequest, LangEn) == "" {
		t.Fatal("标准码必须有双语文案")
	}
	for code := range problemTitles {
		if Bilingual(problemTitles[code]).Zh == "" || problemTitles[code].En == "" ||
			problemDetails[code].Zh == "" || problemDetails[code].En == "" {
			t.Errorf("%q 文案目录不完整", code)
		}
	}
	if got := ProblemTitle(ProblemCode("unlisted"), LangZh); got != "" {
		t.Fatalf("未收录码应返回空串，got %q", got)
	}

	RegisterProblemText(CodeBadRequest, Bilingual{Zh: "入参有误"}, Bilingual{})
	if ProblemTitle(CodeBadRequest, LangZh) != "入参有误" {
		t.Fatal("覆盖未生效")
	}
	if ProblemTitle(CodeBadRequest, LangEn) != "bad request" {
		t.Fatal("空语言位不应覆盖")
	}
	if ProblemDetail(CodeBadRequest, LangZh) == "" {
		t.Fatal("空 detail 不应覆盖掉原目录")
	}
}

// 业务码注册（码表分层）：库只收通用码，业务语义的码（如「未接入某数据源」）
// 由消费方 init 期经 RegisterProblem 定义——本测试即消费方形态示例。
func TestRegisterProblem(t *testing.T) {
	defer resetProblemRegistry() // 注册业务码，用后复位
	const noCrawler ProblemCode = "no_crawler"
	RegisterProblem(noCrawler, http.StatusNotFound,
		Bilingual{Zh: "数据类型未接入", En: "no crawler"},
		Bilingual{Zh: "该平台或数据类型暂未接入", En: "no crawler registered for this platform and data type"})
	if got := StatusForCode(noCrawler); got != http.StatusNotFound {
		t.Fatalf("注册状态未生效：StatusForCode = %d", got)
	}
	if ProblemTitle(noCrawler, LangZh) != "数据类型未接入" || ProblemDetail(noCrawler, LangEn) == "" {
		t.Fatal("注册文案未生效")
	}

	// 只注文案未注状态的码：状态落兜底 502（网关原则；装配缺陷测试期应暴露）
	RegisterProblemText(ProblemCode("text_only"), Bilingual{Zh: "仅文案"}, Bilingual{})
	if got := StatusForCode("text_only"); got != http.StatusBadGateway {
		t.Fatalf("未注册状态应兜底 502，got %d", got)
	}
	if ProblemTitle(ProblemCode("text_only"), LangZh) != "仅文案" {
		t.Fatal("文案注册未生效")
	}
}

// Problem 信封 JSON 形状：Code/Timestamp/Debug 恒在，Instance/TraceID/
// Upstream/Errors 按内容缺席——客户端契约逐字节锁定，改形状先改这里。
func TestProblemJSONShape(t *testing.T) {
	full, _ := json.Marshal(Problem{
		Type: "/errors/upstream-anti-bot", Title: "上游风控拦截", Status: 502,
		Detail: "被上游风控拦截，请稍后重试",
		Code:   "upstream_anti_bot", Timestamp: time.Date(2026, 10, 27, 10, 25, 12, 0, time.UTC),
		TraceID: "1a2b3c4d", Instance: "/api/aggregate#1a2b3c4d",
		Upstream: &UpstreamInfo{Provider: "ctrip:vacation-meta", HTTPStatus: 418},
		Errors:   []FieldError{{Pointer: "/platform", Code: "required", Message: "platform is required"}},
		Debug:    "capture missing",
	})
	for _, member := range []string{`"type"`, `"title"`, `"status"`, `"detail"`, `"instance"`,
		`"code"`, `"timestamp"`, `"trace_id"`, `"upstream"`, `"errors"`, `"debug"`} {
		if !strings.Contains(string(full), member) {
			t.Errorf("全量信封缺成员 %s：%s", member, full)
		}
	}

	minimal, _ := json.Marshal(Problem{
		Type: "/errors/bad-request", Title: "参数错误", Status: 400, Detail: "…",
		Code: "bad_request", Timestamp: time.Now(), Debug: "…",
	})
	for _, member := range []string{"instance", "trace_id", "upstream", `"errors"`} {
		if strings.Contains(string(minimal), `"`+member+`"`) {
			t.Errorf("最小信封不应出现 %s：%s", member, minimal)
		}
	}
	if !strings.Contains(string(minimal), `"status":400`) {
		t.Errorf("status 应为数值：%s", minimal)
	}
}

func TestIsSystemCode(t *testing.T) {
	defer resetProblemRegistry() // 覆盖标准码文案，用后复位
	system := []ProblemCode{
		CodeBadRequest, CodeUnsupportedURL, CodeUnauthorized, CodeForbidden,
		CodeNotFound, CodeMethodNotAllowed, CodeConflict, CodeLocked,
		CodeTooManyRequests, CodeNotAcceptable, CodeInternal, CodeNotImplemented,
		CodeServiceUnavailable, CodeSkeletonNotWired, CodeParamMissing,
		CodeUpstreamNotFound, CodeUpstreamAuth, CodeUpstreamAntiBot,
		CodeUpstreamRateLimited, CodeUpstreamTimeout, CodeUpstreamUnavailable,
		CodeUpstreamError,
	}
	for _, c := range system {
		if !IsSystemCode(c) {
			t.Errorf("IsSystemCode(%q) = false, want true（标准码表全集）", c)
		}
	}
	if IsSystemCode("no_crawler") {
		t.Error(`IsSystemCode("no_crawler") = true, want false（业务注册码不入系统集）`)
	}
	if IsSystemCode("bogus") {
		t.Error(`IsSystemCode("bogus") = true, want false（未知码）`)
	}
	// 注册覆盖标准码文案（改文案不改类别），判定不受影响；用后还原避免污染他例。
	old := Bilingual{Zh: ProblemTitle(CodeNotFound, LangZh), En: ProblemTitle(CodeNotFound, LangEn)}
	RegisterProblemText(CodeNotFound, Bilingual{Zh: "订单不存在"}, Bilingual{})
	if !IsSystemCode(CodeNotFound) {
		t.Error("覆盖标准码文案后 IsSystemCode(CodeNotFound) = false, want true（类别不随文案覆盖变）")
	}
	RegisterProblemText(CodeNotFound, old, Bilingual{})
	if ProblemTitle(CodeNotFound, LangZh) != old.Zh {
		t.Errorf("还原失败: ProblemTitle = %q, want %q", ProblemTitle(CodeNotFound, LangZh), old.Zh)
	}
}

// Error 是域层错误的标准形态（R6 单一契约 error 侧）：码 + 可选动态文案，
// 哨兵全集覆盖管理/通用系统码（上游族必配 upstream 上下文，不出哨兵）。
func TestErrorType(t *testing.T) {
	e := New(CodeConflict, "库存不足")
	if e.Error() != "conflict" || e.Detail != "库存不足" {
		t.Fatalf("Error: %q %q", e.Error(), e.Detail)
	}
	if e := New(CodeNotFound); e.Detail != "" {
		t.Fatalf("无 detail 构造: %q", e.Detail)
	}
	sentinels := map[*Error]ProblemCode{
		ErrBadRequest: CodeBadRequest, ErrUnauthorized: CodeUnauthorized,
		ErrForbidden: CodeForbidden, ErrNotFound: CodeNotFound,
		ErrMethodNotAllowed: CodeMethodNotAllowed, ErrConflict: CodeConflict,
		ErrLocked: CodeLocked, ErrTooManyRequests: CodeTooManyRequests,
		ErrInternal: CodeInternal, ErrNotImplemented: CodeNotImplemented,
		ErrServiceUnavailable: CodeServiceUnavailable,
	}
	for s, code := range sentinels {
		if s.Code != code || s.Detail != "" {
			t.Errorf("哨兵 %v = {%q, %q}, want {%q, \"\"}", s, s.Code, s.Detail, code)
		}
		if !IsSystemCode(s.Code) {
			t.Errorf("哨兵码 %q 必须是系统码", s.Code)
		}
	}
}
