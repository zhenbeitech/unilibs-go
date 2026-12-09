// Package api 是 IAM kit 的契约面：Service/Principal 等接口与类型、存储契约
// （IdentityStore 等）与错误体系。零外部依赖的叶子包，宿主只依赖本包即可面向
// 接口编程；local/远端实现与根包工厂另行装配（见 iam/README.md）。
// 本模块不依赖任何业务模块；错误/uuid 等公共件均为自带实现。
package api

import "fmt"

// Error 是本模块唯一的错误类型（code = HTTP 状态码，msg 为开发者诊断文本），
// 宿主可直接换回自家错误类型。
type Error struct {
	Code int
	Msg  string
}

func (e *Error) Error() string { return fmt.Sprintf("iam: %d %s", e.Code, e.Msg) }

// NewError 构造带具体诊断文本的错误。
func NewError(code int, msg string) *Error { return &Error{Code: code, Msg: msg} }

// 预置哨兵错误；需要更具体诊断文本时用 NewError 同码新建。
var (
	ErrBadRequest         = NewError(400, "bad request")
	ErrUnauthorized       = NewError(401, "unauthorized")
	ErrForbidden          = NewError(403, "forbidden")
	ErrNotFound           = NewError(404, "not found")
	ErrConflict           = NewError(409, "conflict")
	ErrTooManyRequests    = NewError(429, "too many requests")
	ErrInternal           = NewError(500, "internal error")
	ErrNotImplemented     = NewError(501, "not implemented")
	ErrServiceUnavailable = NewError(503, "service unavailable")
	// ErrPermissionSourceUnavailable 是权限事实源 fail-closed（对齐 Kotlin
	// PermissionSourceUnavailable，词表 §5.1）：角色存储/宿主 Resolver 等事实源
	// 不可达时 Login/Verify 上抛——「无法判定」不是「无权限」，禁止返回空集
	// 冒充"确无任何权限"的合法判定（空集仍是无角色主体的正常结果）。
	ErrPermissionSourceUnavailable = NewError(503, "permission source unavailable")
)

// StatusCode 提取错误的 HTTP 状态码；非 *Error/*PendingError 一律按 500 处理。
func StatusCode(err error) int {
	if e, ok := err.(*Error); ok {
		return e.Code
	}
	if p, ok := err.(*PendingError); ok {
		return p.Code
	}
	return 500
}

// Pending 门种类（PendingError.Kind 取值）。
const (
	PendingMFA             = "mfa_required"              // 需 MFA 二次验证（VerifyMFA）
	PendingTenantSelection = "tenant_selection_required" // 需多租户选择
)

// TenantRef 是租户选择门的候选租户（对齐远端身份服务端 LoginResp wire:
// available_tenants 条目 {id,code,name,logo}）。
type TenantRef struct {
	ID   string `json:"id"`
	Code string `json:"code"`
	Name string `json:"name"`
	Logo string `json:"logo"`
}

// PendingError 表示认证流程被中间门拦截（MFA 二次验证 / 多租户选择），非最终
// 失败：宿主用 errors.As 取出 MFAToken/SelectionToken 提交对应二次端点，替代
// 对裸 401/409 的解析。Code 保留 HTTP 语义码（mfa → 401、tenant → 409），
// Kind 供程序分支，中间凭证只走结构化字段不进错误文本。
type PendingError struct {
	Code             int         // HTTP 语义码
	Kind             string      // PendingMFA / PendingTenantSelection
	MFAToken         string      // mfa 门：一次性中间凭证（服务端验证对错都消费）
	SelectionToken   string      // 租户选择门：选择中间凭证
	AvailableTenants []TenantRef // 租户选择门：候选租户
}

func (e *PendingError) Error() string { return fmt.Sprintf("iam: %d pending %s", e.Code, e.Kind) }
