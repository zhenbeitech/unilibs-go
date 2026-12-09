package rest

import (
	"encoding/json"
	"testing"
	"time"
)

func TestFlexTimeUnmarshal(t *testing.T) {
	cases := map[string]string{
		`"2026-08-01T00:00:00Z"`:      "RFC3339 UTC",
		`"2026-08-01T00:00:00+08:00"`: "RFC3339 偏移",
		`"2026-08-01T00:00:00"`:       "无时区日期时间（标准 §五.4）",
		`"2026-08-01 00:00:00"`:       "空格分隔",
		`"2026-08-01"`:                "纯日期",
	}
	for raw, why := range cases {
		var ft FlexTime
		if err := json.Unmarshal([]byte(raw), &ft); err != nil {
			t.Fatalf("%s (%s): %v", why, raw, err)
		}
		if ft.Year() != 2026 || ft.Month() != 8 {
			t.Fatalf("%s: got %v", why, ft.Time)
		}
	}
	for _, raw := range []string{`"null"`, `""`, `null`} {
		var ft FlexTime
		if err := json.Unmarshal([]byte(raw), &ft); err != nil {
			t.Fatalf("blank %s: %v", raw, err)
		}
		if !ft.Time.IsZero() {
			t.Fatalf("blank %s: want zero, got %v", raw, ft.Time)
		}
	}
	var ft FlexTime
	if err := json.Unmarshal([]byte(`"昨天"`), &ft); err == nil {
		t.Fatal("want error for non-ISO literal")
	}
}

func TestFlexTimeMarshalAndPtr(t *testing.T) {
	// 出网 = 服务器本地时区 naive 日期时间（标准 §五.4，无时区后缀）：
	// 期望值按 time.Local 动态计算，测试不绑特定时区。
	v, _ := time.Parse(time.RFC3339, "2026-08-01T00:00:00Z")
	want := `"` + v.In(time.Local).Format("2006-01-02T15:04:05") + `"`
	out, err := json.Marshal(FlexTime{Time: v})
	if err != nil || string(out) != want {
		t.Fatalf("marshal: %s %v, want %s", out, err, want)
	}
	// naive 入网 → 原墙钟出网（往返稳定）
	var ft FlexTime
	if err := json.Unmarshal([]byte(`"2026-08-01 15:30:05"`), &ft); err != nil {
		t.Fatal(err)
	}
	out, _ = json.Marshal(ft)
	if string(out) != `"2026-08-01T15:30:05"` {
		t.Fatalf("naive round-trip: %s", out)
	}
	out, _ = json.Marshal(FlexTime{})
	if string(out) != "null" {
		t.Fatalf("zero marshal: %s", out)
	}
	var nilPtr *FlexTime
	if nilPtr.TimePtr() != nil {
		t.Fatal("nil FlexTime → nil ptr")
	}
	ft = FlexTime{Time: v}
	if p := ft.TimePtr(); p == nil || !p.Equal(v) {
		t.Fatalf("TimePtr: %v", p)
	}
}
