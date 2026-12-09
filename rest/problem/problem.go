// RFC 9457 problem+json v2 错误契约（2026-10-27 定案；
// R6 同日升格为**单一错误契约**——全部 HTTP 面（管理域 + 聚合域）错误响应恒
// problem+json，正本 §八.2/§八.10）。根包 rest 的原 APIError（{code,msg}）
// 适配层已于 2026-10-28 删除批清除——域层错误的唯一形态是本包 Error/哨兵，
// 存量消费方代码同批迁移。「聚合语义」仍在同一信封内：上游是第三方服务
// 时，失败语义区分「调用方的错」与「上游的错」（upstream_* 故障族 +
// upstream.http_status），且下游 4xx 一律不透传（防把调用方前端误踢登录页）。
//
// 本文件只收契约件的抽象层：信封类型、通用码表、状态网关映射、语言协商、
// 双语文案目录与业务码注册钩子——全部纯函数零框架依赖；HTTP 绑定（gin 出口、
// 头注入、trace 接线）由消费方持有（根包 doc.go 既定原则）。两维分离：HTTP
// status 管传输，code 管业务分类（程序判断唯一依据，与状态正交）。
//
// 码表分层（正本 §八.10）：标准码表只收与资源无关的通用码（协议/管理/上游
// 故障词汇，R6 并入管理域系统码）；业务语义的码（如「某数据源未接入」）
// 不入库，由各服务在 init 期经 RegisterProblem 定义状态映射与双语文案——
// 库是抽象，业务码归消费方。扩展成员 upstream/errors/debug 分别承载下游
// 上下文、字段级校验（JSON Pointer，RFC 6901）与原始技术文案。
package problem

import (
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Lang 错误文案语言（problem+json title/detail 的本地化维度；zh 为缺省语言）。
type Lang string

const (
	LangZh Lang = "zh"
	LangEn Lang = "en"
)

// NegotiateLang 语言协商：显式参数（如 ?lang=）> Accept-Language 头 > 缺省
// zh。参数非法（如 fr）不顺延失败，落回下一优先级；Accept-Language 按权重
// 降序识别——每条 `tag;q=x`（q 缺省 1.0、q=0 视为不可接受跳过、q 非法忽略
// 该条），取权重最高的可识别语言，同权重保持客户端出现序（RFC 9110 §12.5.4）；
// zh/zh-* → zh，en/en-* → en，* → 缺省。入参由消费方从传输层取（query 参数
// 值与头原值），本包不做框架耦合。
func NegotiateLang(param, acceptLanguage string) Lang {
	if l := parseLang(param); l != "" {
		return l
	}
	if al := acceptLanguage; al != "" {
		best := Lang("")
		bestQ := float32(-1)
		for _, part := range strings.Split(al, ",") {
			tag, q, ok := parseWeightedTag(part)
			l := parseLang(tag)
			if !ok || l == "" || q <= 0 {
				continue
			}
			// 严格大于：同权重保持首现序（等价于稳定排序取最优）
			if q > bestQ {
				best, bestQ = l, q
			}
		}
		if best != "" {
			return best
		}
	}
	return LangZh
}

// parseWeightedTag 拆一条 Accept-Language 项：`tag` 或 `tag;q=权重`。
// 权重非数值/负数 → 该条作废（ok=false）；q 大小写不敏感。
func parseWeightedTag(part string) (tag string, q float32, ok bool) {
	tag = strings.TrimSpace(part)
	q = 1
	if i := strings.IndexByte(tag, ';'); i >= 0 {
		attr := strings.TrimSpace(tag[i+1:])
		tag = strings.TrimSpace(tag[:i])
		if len(attr) < 2 || (attr[0] != 'q' && attr[0] != 'Q') || attr[1] != '=' {
			return "", 0, false
		}
		v, err := strconv.ParseFloat(strings.TrimSpace(attr[2:]), 32)
		if err != nil || v < 0 {
			return "", 0, false
		}
		q = float32(v)
	}
	return tag, q, tag != ""
}

// parseLang 单条语言标签解析（剥 ;q= 权重段后前缀匹配）；不认识返回空串。
func parseLang(tag string) Lang {
	if i := strings.IndexByte(tag, ';'); i >= 0 {
		tag = strings.TrimSpace(tag[:i])
	}
	switch tag = strings.ToLower(tag); {
	case tag == "zh" || strings.HasPrefix(tag, "zh-") || tag == "*":
		return LangZh
	case tag == "en" || strings.HasPrefix(tag, "en-"):
		return LangEn
	}
	return ""
}

// Bilingual 一条双语文案（zh 缺省语言）。
type Bilingual struct{ Zh, En string }

// Pick 按语言取文案。
func (b Bilingual) Pick(l Lang) string {
	if l == LangEn {
		return b.En
	}
	return b.Zh
}

// ProblemCode 业务错误码（problem+json 扩展成员 code 的值域）：程序判断
// 唯一依据，与 HTTP 状态正交。标准码表只收通用码（见下方常量与 StatusForCode
// 映射）；业务语义的码由服务经 RegisterProblem 注册，注册码优先于标准表
// 参与 StatusForCode 判定。
type ProblemCode string

const (
	CodeBadRequest          ProblemCode = "bad_request"
	CodeUnsupportedURL      ProblemCode = "unsupported_url"
	CodeUnauthorized        ProblemCode = "unauthorized"
	CodeForbidden           ProblemCode = "forbidden"
	CodeNotFound            ProblemCode = "not_found"
	CodeMethodNotAllowed    ProblemCode = "method_not_allowed"
	CodeConflict            ProblemCode = "conflict"
	CodeLocked              ProblemCode = "locked"
	CodeTooManyRequests     ProblemCode = "too_many_requests"
	CodeNotAcceptable       ProblemCode = "not_acceptable"
	CodeInternal            ProblemCode = "internal"
	CodeNotImplemented      ProblemCode = "not_implemented"
	CodeServiceUnavailable  ProblemCode = "service_unavailable"
	CodeSkeletonNotWired    ProblemCode = "skeleton_not_wired"
	CodeParamMissing        ProblemCode = "param_missing"
	CodeUpstreamNotFound    ProblemCode = "upstream_not_found"
	CodeUpstreamAuth        ProblemCode = "upstream_auth_required"
	CodeUpstreamAntiBot     ProblemCode = "upstream_anti_bot"
	CodeUpstreamRateLimited ProblemCode = "upstream_rate_limited"
	CodeUpstreamTimeout     ProblemCode = "upstream_timeout"
	CodeUpstreamUnavailable ProblemCode = "upstream_unavailable"
	CodeUpstreamError       ProblemCode = "upstream_error"
)

// UpstreamInfo 下游外部服务错误上下文（聚合/转发域专属扩展成员）：provider
// 是失败目标标识（如 "partner:detail"，多目标全败时逗号并列），http_status
// 是第三方原始 HTTP 状态（0 = 非上游响应，字段缺席）。
type UpstreamInfo struct {
	Provider   string `json:"provider,omitempty"`
	HTTPStatus int    `json:"http_status,omitempty"`
}

// FieldError 字段级校验错误（errors[] 成员）：pointer 为 JSON Pointer
// （RFC 6901）字段路径；code 是机器关键词（required 等）；message 是约束
// 提示——机器口径，不做逐字段双语（本地化汇总在 detail）。errors[] 是
// 批量语义：校验层全量收集后一次返回（表单多项同错一揽子回显），不 fail-fast。
type FieldError struct {
	Pointer string `json:"pointer"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

// Problem problem+json 错误体：前五成员是 RFC 9457 标准位，其余是本契约的
// 扩展位。Code 恒有值（错误响应必带业务码）；Timestamp/Debug 恒有值
// （错误时刻 / 原始技术文案——排障对账用，不翻译）；Upstream/Errors 按
// 错误来源可选出现。
type Problem struct {
	Type      string        `json:"type"`               // 问题类型 URI（"/errors/<slug>"，由 code 派生）
	Title     string        `json:"title"`              // 按类型稳定的短标题（随语言协商本地化）
	Status    int           `json:"status"`             // HTTP 状态（=响应状态码）
	Detail    string        `json:"detail"`             // 用户可行动提示（随语言协商本地化）
	Instance  string        `json:"instance,omitempty"` // 本次错误出现实例（约定 路径#trace_id）
	Code      string        `json:"code"`               // 业务错误码，程序判断唯一依据
	Timestamp time.Time     `json:"timestamp"`          // 错误发生时刻（ISO 8601 UTC）
	TraceID   string        `json:"trace_id,omitempty"` // 与访问日志同 id，可对账；响应另带 X-Trace-Id 头
	Upstream  *UpstreamInfo `json:"upstream,omitempty"` // 下游外部服务错误上下文
	Errors    []FieldError  `json:"errors,omitempty"`   // 字段级校验明细（JSON Pointer）
	Debug     string        `json:"debug"`              // 原始技术文案（不翻译）
}

// problemStatuses 消费方注册的业务码状态映射（RegisterProblem 写入，
// StatusForCode 优先读取）。
var problemStatuses sync.Map // ProblemCode → int

// StatusForCode 状态网关映射：先查消费方注册表，再落标准码表。客户端问题
// 400（语法/缺参）、401（未认证）、404（目标不存在）、406（表示不可接受）
// 与 422（语法合法但业务不支持）；上游问题按故障性质细分 502（业务性失败：
// 无目标/需认证/风控/兜底）/503（不可达 + 限流——上游 429 不透传）/504
// （超时）。**下游 4xx 一律不透传**（防把调用方前端误踢登录页），原始状态走
// upstream.http_status。未注册的未知码兜底 502（网关原则：不可判别按上游
// 失败处理——只注文案未注状态属装配缺陷，测试期应暴露）。
func StatusForCode(code ProblemCode) int {
	if v, ok := problemStatuses.Load(code); ok {
		return v.(int)
	}
	switch code {
	case CodeBadRequest, CodeParamMissing:
		return http.StatusBadRequest
	case CodeUnsupportedURL:
		return http.StatusUnprocessableEntity
	case CodeUnauthorized:
		return http.StatusUnauthorized
	case CodeForbidden: // R6：管理域系统码并入标准表（§八.10）
		return http.StatusForbidden
	case CodeNotFound:
		return http.StatusNotFound
	case CodeMethodNotAllowed:
		return http.StatusMethodNotAllowed
	case CodeConflict:
		return http.StatusConflict
	case CodeLocked:
		return http.StatusLocked
	case CodeTooManyRequests:
		return http.StatusTooManyRequests
	case CodeNotAcceptable:
		return http.StatusNotAcceptable
	case CodeInternal:
		return http.StatusInternalServerError
	case CodeNotImplemented, CodeSkeletonNotWired:
		return http.StatusNotImplemented
	case CodeServiceUnavailable:
		return http.StatusServiceUnavailable
	case CodeUpstreamTimeout:
		return http.StatusGatewayTimeout
	case CodeUpstreamUnavailable, CodeUpstreamRateLimited:
		return http.StatusServiceUnavailable
	default: // upstream_not_found / auth / anti_bot / error 与未注册码
		return http.StatusBadGateway
	}
}

// DefaultCodeForStatus 未显式分类的错误按 HTTP 状态落缺省业务码（薄壳出口
// 的存量调用点走这里）；与 StatusForCode 按状态桶互逆——一桶多码取代表码
// （如 503 桶 = unavailable/rate_limited 两码，取 upstream_unavailable）。
// 未知状态兜底 internal。
func DefaultCodeForStatus(status int) ProblemCode {
	switch status {
	case http.StatusBadRequest:
		return CodeBadRequest
	case http.StatusUnauthorized:
		return CodeUnauthorized
	case http.StatusForbidden: // R6 增补：只加不改，既有桶代表零漂移
		return CodeForbidden
	case http.StatusNotFound:
		return CodeNotFound
	case http.StatusMethodNotAllowed:
		return CodeMethodNotAllowed
	case http.StatusConflict:
		return CodeConflict
	case http.StatusLocked:
		return CodeLocked
	case http.StatusTooManyRequests:
		return CodeTooManyRequests
	case http.StatusNotAcceptable:
		return CodeNotAcceptable
	case http.StatusUnprocessableEntity:
		return CodeUnsupportedURL
	case http.StatusNotImplemented:
		return CodeSkeletonNotWired
	case http.StatusBadGateway:
		return CodeUpstreamError
	case http.StatusServiceUnavailable:
		return CodeUpstreamUnavailable
	case http.StatusGatewayTimeout:
		return CodeUpstreamTimeout
	default:
		return CodeInternal
	}
}

// TypeOf 业务码 → 问题类型 URI（snake → kebab：unsupported_url →
// "/errors/unsupported-url"）。相对 URI RFC 9457 合法（无部署域名概念）。
func TypeOf(code ProblemCode) string {
	return "/errors/" + strings.ReplaceAll(string(code), "_", "-")
}

// problemTitles / problemDetails 标准码表的双语文案目录：title 按 RFC 9457
// 语义「按类型稳定」；detail 是该类失败的用户可行动提示（通用措辞，不含
// 业务域词汇）。服务可经 RegisterProblem/RegisterProblemText 在 init 期
// 整码覆盖（例如通用措辞不适合自己域的场合）。缺省目录以函数承载（目录
// 是包级可变量，注册即写入；测试期复位回缺省，见 reset_test.go）。
var (
	problemTitles  = defaultProblemTitles()
	problemDetails = defaultProblemDetails()
)

func defaultProblemTitles() map[ProblemCode]Bilingual {
	return map[ProblemCode]Bilingual{
		CodeBadRequest:          {"参数错误", "bad request"},
		CodeUnsupportedURL:      {"不支持的链接", "unsupported url"},
		CodeUnauthorized:        {"未授权", "unauthorized"},
		CodeForbidden:           {"无权限", "forbidden"},
		CodeNotFound:            {"目标不存在", "not found"},
		CodeMethodNotAllowed:    {"方法不支持", "method not allowed"},
		CodeConflict:            {"状态冲突", "conflict"},
		CodeLocked:              {"并发冲突", "locked"},
		CodeTooManyRequests:     {"请求过于频繁", "too many requests"},
		CodeNotAcceptable:       {"表示不可接受", "not acceptable"},
		CodeInternal:            {"服务内部错误", "internal error"},
		CodeNotImplemented:      {"功能未实现", "not implemented"},
		CodeServiceUnavailable:  {"服务暂不可用", "service unavailable"},
		CodeSkeletonNotWired:    {"能力未实现", "not implemented"},
		CodeParamMissing:        {"缺少参数", "param missing"},
		CodeUpstreamNotFound:    {"上游无此目标", "upstream not found"},
		CodeUpstreamAuth:        {"上游需认证", "upstream auth required"},
		CodeUpstreamAntiBot:     {"上游风控拦截", "upstream anti-bot"},
		CodeUpstreamRateLimited: {"上游限流", "upstream rate limited"},
		CodeUpstreamTimeout:     {"上游超时", "upstream timeout"},
		CodeUpstreamUnavailable: {"上游不可用", "upstream unavailable"},
		CodeUpstreamError:       {"上游失败", "upstream error"},
	}
}

func defaultProblemDetails() map[ProblemCode]Bilingual {
	return map[ProblemCode]Bilingual{
		CodeBadRequest: {
			"请求参数不合法，请检查入参",
			"invalid request parameters, please check your input",
		},
		CodeUnsupportedURL: {
			"暂不支持该链接",
			"this link is not supported",
		},
		CodeUnauthorized: {
			"缺少或无效的凭证",
			"missing or invalid credentials",
		},
		CodeForbidden: {
			"已登录但无该操作权限",
			"you are not allowed to perform this operation",
		},
		CodeNotFound: {
			"请求的目标不存在或已失效",
			"the requested target does not exist or is no longer available",
		},
		CodeMethodNotAllowed: {
			"该 HTTP 方法不适用于此端点",
			"the HTTP method is not supported by this endpoint",
		},
		CodeConflict: {
			"请求与当前资源状态冲突",
			"the request conflicts with the current state of the resource",
		},
		CodeLocked: {
			"并发请求冲突，请稍后重试",
			"a concurrent request is in flight, please retry later",
		},
		CodeTooManyRequests: {
			"请求过于频繁，请稍后重试",
			"too many requests, please slow down and retry later",
		},
		CodeNotAcceptable: {
			"无可接受的响应表示",
			"no acceptable representation",
		},
		CodeInternal: {
			"服务内部错误，请稍后重试",
			"internal server error, please try again later",
		},
		CodeNotImplemented: {
			"该功能尚未实现或未开启",
			"this capability is not implemented or not enabled",
		},
		CodeServiceUnavailable: {
			"服务暂不可用，请稍后重试",
			"the service is temporarily unavailable, please try again later",
		},
		CodeSkeletonNotWired: {
			"该能力尚未实现",
			"this capability is not implemented yet",
		},
		CodeParamMissing: {
			"缺少必填参数或参数格式不正确",
			"required parameter missing or invalid",
		},
		CodeUpstreamNotFound: {
			"上游目标不存在或已失效，请更换后重试",
			"the upstream target does not exist or is no longer available, please try another one",
		},
		CodeUpstreamAuth: {
			"暂时无法读取上游内容，上游页面可能需要登录或无权限",
			"cannot read from upstream, the page may require login or access permission",
		},
		CodeUpstreamAntiBot: {
			"被上游风控拦截，请稍后重试",
			"blocked by upstream anti-bot measures, please try again later",
		},
		CodeUpstreamRateLimited: {
			"上游服务限流中，请稍后重试",
			"the upstream service is rate limiting, please try again later",
		},
		CodeUpstreamTimeout: {
			"上游响应超时，请稍后重试",
			"the upstream response timed out, please try again later",
		},
		CodeUpstreamUnavailable: {
			"上游服务暂不可达，请稍后重试",
			"the upstream service is temporarily unreachable, please try again later",
		},
		CodeUpstreamError: {
			"上游请求失败，请重试",
			"the upstream request failed, please retry",
		},
	}
}

// systemCodes 系统码全集快照：以标准码表（defaultProblemTitles）的收录为准
// （15 值），包初始化期定格——后续 RegisterProblem* 对文案目录的写入不影响
// 判定。「收录进标准码表」即声明系统码，单一事实源。
var systemCodes = func() map[ProblemCode]struct{} {
	s := make(map[ProblemCode]struct{}, len(problemTitles))
	for c := range problemTitles {
		s[c] = struct{}{}
	}
	return s
}()

// IsSystemCode 判别系统码（正本 §八.10 两级错误模型）：标准码表命中即系统级
// ——即使业务经 RegisterProblem 覆盖了该码的状态/文案，类别仍是系统码；业务
// 注册码与未知码恒 false。两级分界：系统码词汇与资源无关（协议/上游故障语义），
// 由标准演进——业务需要新系统码提级进 unilibs，不在本地注册（本地注册的
// 「系统码」他服不识，即业务码）。典型用法：edge 日志/告警分流——系统 5xx
// 告警值班，业务 4xx 进指标。
func IsSystemCode(code ProblemCode) bool {
	_, ok := systemCodes[code]
	return ok
}

// RegisterProblem 注册一个业务错误码：状态映射 + 双语文案（服务 init 期
// 调用）。标准码表只收通用码；「某数据源未接入」这类业务语义的码由各服务
// 在此定义——库是抽象，业务码归消费方。语言位留空则该位不覆盖（对已收录
// 码可只改一语，对全新码应两语齐给）。已注册码优先于标准码表参与
// StatusForCode 判定。
func RegisterProblem(code ProblemCode, status int, title, detail Bilingual) {
	problemStatuses.Store(code, status)
	RegisterProblemText(code, title, detail)
}

// RegisterProblemText 整码覆盖一个业务码的双语文案（服务 init 期调用）；
// 按语言位合并——留空的语言位保持目录原值，便于只改一语。不注册状态映射；
// 全新业务码应走 RegisterProblem。
func RegisterProblemText(code ProblemCode, title, detail Bilingual) {
	if title.Zh != "" || title.En != "" {
		old := problemTitles[code]
		if title.Zh != "" {
			old.Zh = title.Zh
		}
		if title.En != "" {
			old.En = title.En
		}
		problemTitles[code] = old
	}
	if detail.Zh != "" || detail.En != "" {
		old := problemDetails[code]
		if detail.Zh != "" {
			old.Zh = detail.Zh
		}
		if detail.En != "" {
			old.En = detail.En
		}
		problemDetails[code] = old
	}
}

// ProblemTitle 业务码在指定语言下的稳定短标题；未收录返回空串（投递层兜底，
// 如回退 code 字面量）。
func ProblemTitle(code ProblemCode, l Lang) string { return problemTitles[code].Pick(l) }

// ProblemDetail 业务码在指定语言下的用户可行动提示；未收录返回空串（投递层
// 兜底回原始技术文案，永不空 detail）。
func ProblemDetail(code ProblemCode, l Lang) string { return problemDetails[code].Pick(l) }
