package problem

// errs.go——Error 是域层错误的标准形态（R6 单一错误契约的 error 侧，
// 2026-10-27）：全部 HTTP 面错误响应恒 problem+json（正本 §八.2/§八.10），
// 域代码返回 *Error 携带机器码，edge.WriteError 据码装配响应。
//
// 用法：
//
//	return problem.New(problem.CodeConflict, "库存不足")          // 动态 detail
//	return problem.ErrNotFound                                    // 哨兵直用
//	WriteProblem(w, r, problem.CodeUpstreamTimeout,
//	    WithUpstream("partner:detail", 504))                      // 富上下文直接走出口
//
// 业务语义的码不造哨兵——装配期 RegisterProblem 注册（码表分层，见 problem.go）。

// Error 携带机器码的域层错误：Code 是程序判别唯一依据（string，snake_case），
// Detail 是可选动态文案（非空时覆盖码表目录文案；空 = 用目录双语文案）。
// 不携带 upstream/errors 等富上下文——需要的场合直接调 edge.WriteProblem。
type Error struct {
	Code   ProblemCode
	Detail string
}

// Error 实现 error 接口：错误文本即机器码（稳定，可作日志检索键）。
func (e *Error) Error() string { return string(e.Code) }

// New 构造域层错误；detail 可选（动态文案，如「有 N 项需要修改」）。
func New(code ProblemCode, detail ...string) *Error {
	e := &Error{Code: code}
	if len(detail) > 0 {
		e.Detail = detail[0]
	}
	return e
}

// 哨兵全集（系统码表的管理/通用子集，对齐 §七/§八.10；上游故障族不带哨兵
// ——它们必配 upstream 上下文，直接走 WriteProblem + WithUpstream）。
var (
	ErrBadRequest         = New(CodeBadRequest)
	ErrUnauthorized       = New(CodeUnauthorized)
	ErrForbidden          = New(CodeForbidden)
	ErrNotFound           = New(CodeNotFound)
	ErrMethodNotAllowed   = New(CodeMethodNotAllowed)
	ErrConflict           = New(CodeConflict)
	ErrLocked             = New(CodeLocked)
	ErrTooManyRequests    = New(CodeTooManyRequests)
	ErrInternal           = New(CodeInternal)
	ErrNotImplemented     = New(CodeNotImplemented)
	ErrServiceUnavailable = New(CodeServiceUnavailable)
)
