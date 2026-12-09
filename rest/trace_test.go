package rest

import (
	"context"
	"testing"
	"time"
)

func TestTraceIDContextRoundTrip(t *testing.T) {
	if got := TraceIDFromContext(context.Background()); got != "" {
		t.Fatalf("uninjected context must read empty, got %q", got)
	}
	ctx := WithTraceID(context.Background(), "req-42")
	if got := TraceIDFromContext(ctx); got != "req-42" {
		t.Fatalf("want req-42, got %q", got)
	}
}

// 派生 context（超时/取消包装）不丢 trace 值——出口经 r.Context() 读回时
// 中间件链可能已层层包装。
func TestTraceIDSurvivesDerivedContext(t *testing.T) {
	ctx := WithTraceID(context.Background(), "req-7")
	derived, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	if got := TraceIDFromContext(derived); got != "req-7" {
		t.Fatalf("derived context lost trace id, got %q", got)
	}
}
