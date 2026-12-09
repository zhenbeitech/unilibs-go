package pagination

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestParseLimitClamps(t *testing.T) {
	for _, c := range []struct{ in, want int }{
		{0, 20}, {-3, 20}, {500, 100}, {50, 50},
	} {
		if got := ParseLimit(c.in); got != c.want {
			t.Fatalf("ParseLimit(%d) = %d, want %d", c.in, got, c.want)
		}
	}
}

func TestCursorPageEnvelopeShape(t *testing.T) {
	more := "b64opaque"
	b, _ := json.Marshal(CursorOf([]string{"a", "b"}, &more))
	if string(b) != `{"data":["a","b"],"next_cursor":"b64opaque"}` {
		t.Fatalf("got %s", b)
	}
	b, _ = json.Marshal(CursorOf[string](nil, NoCursor()))
	if string(b) != `{"data":[],"next_cursor":null}` {
		t.Fatalf("end-of-page must be explicit null, got %s", b)
	}
}

func TestEnsureUniqueSortKey(t *testing.T) {
	// §四.5 MUST：排序键含唯一列兜底才放行
	if err := EnsureUniqueSortKey([]string{"created_at", "name"}, "id"); err == nil {
		t.Fatal("missing unique key must fail")
	}
	if err := EnsureUniqueSortKey([]string{"created_at", "id"}, "id"); err != nil {
		t.Fatalf("unique key present: %v", err)
	}
	if err := EnsureUniqueSortKey([]string{"id"}, "uuid", "id"); err != nil {
		t.Fatalf("multi unique candidates: %v", err)
	}
	// 空 sort / 无唯一列声明 → 恒错（端点接线期即拦）
	if err := EnsureUniqueSortKey(nil, "id"); err == nil {
		t.Fatal("empty sort must fail")
	}
	if err := EnsureUniqueSortKey([]string{"created_at"}); err == nil {
		t.Fatal("no unique declared must fail")
	}
}

func TestCursorCodec(t *testing.T) {
	// 编码可往返；URL-safe 无填充（ '=' 不出现，可直接进 query 值）
	cur, err := EncodeCursor([]any{"abc", 42, 3.5, time.Date(2026, 8, 1, 0, 0, 0, 0, time.UTC)})
	if err != nil {
		t.Fatal(err)
	}
	if strings.ContainsAny(cur, "=/+") {
		t.Fatalf("cursor must be URL-safe unpadded: %s", cur)
	}
	keys, err := DecodeCursor(cur)
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 4 || keys[0] != "abc" || keys[1] != float64(42) || keys[2] != 3.5 {
		t.Fatalf("round-trip: %#v", keys)
	}
	// time 序列化为 RFC3339 字符串回读（资源侧自行重定型——文档契约）
	if s, ok := keys[3].(string); !ok || !strings.HasPrefix(s, "2026-08-01T00:00:00") {
		t.Fatalf("time in cursor: %#v", keys[3])
	}

	// 一切非法形态归一 ErrInvalidCursor（400 invalid cursor，不降级不回首页）
	badCases := []string{"", "  ", "!!!not-base64!!!", "aGVsbG8"} // 空串/垃圾/非法 base64 长度
	// 合法编码但版本不识（v=999）：过期 cursor 的等价形态
	foreign, _ := json.Marshal(cursorPayload{V: 999, K: []any{}})
	badCases = append(badCases, base64.RawURLEncoding.EncodeToString(foreign))
	for _, bad := range badCases {
		if _, err := DecodeCursor(bad); !errors.Is(err, ErrInvalidCursor) {
			t.Fatalf("DecodeCursor(%q): want ErrInvalidCursor, got %v", bad, err)
		}
	}
	// 合法 base64 但内容不是 cursor JSON → 同样归一
	if _, err := DecodeCursor("aGVsbG8_d29ybGQ"); !errors.Is(err, ErrInvalidCursor) {
		t.Fatalf("garbage payload: %v", err)
	}
}
