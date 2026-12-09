package rest

// trace.go——请求追踪 id 的 context 接线（REST 标准 §八.2 trace_id，MAY 级）。
// 自 errors.go 拆出（2026-10-28 APIError 删除批）：错误契约自 R6 起唯一在子包
// problem，根包不再持有任何错误类型；trace 接线是 problem 信封（trace_id 与
// instance=路径#trace_id）和 X-Trace-Id 响应头的共同地基——edge.Trace 请求
// 入口注入一次，出口与日志从这里读回。

import "context"

type traceIDKey struct{}

// WithTraceID 把排障 requestId 放进 context（edge 请求入口调用一次）。
func WithTraceID(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, traceIDKey{}, id)
}

// TraceIDFromContext 读回 requestId，未注入返回空串。
func TraceIDFromContext(ctx context.Context) string {
	if v, ok := ctx.Value(traceIDKey{}).(string); ok {
		return v
	}
	return ""
}
