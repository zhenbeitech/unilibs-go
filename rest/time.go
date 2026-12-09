package rest

// 请求侧宽松时间类型（REST 标准 §五.4）：时间一律 ISO-8601 字符串，
// 接受带时区偏移的 RFC3339 与无时区的日期时间/日期形态（按服务器本地时区解析）。

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// FlexTime 是请求体的宽松时间字段：反序列化接受
// `2026-08-01T00:00:00Z` / `2026-08-01T00:00:00+08:00` / `2026-08-01T00:00:00` /
// `2026-08-01 00:00:00` / `2026-08-01`；序列化输出服务器本地时区的无时区后缀
// 日期时间（标准 §五.4 定标形态 `2026-08-01T00:00:00`——带偏移的入网值先归一
// 到本地墙钟再出网，与 Kotlin/TS 家族出网一致）；空串与 null 均为零值。
type FlexTime struct {
	time.Time
}

var flexTimeLayouts = []string{
	time.RFC3339,
	"2006-01-02T15:04:05",
	"2006-01-02 15:04:05",
	"2006-01-02",
}

// flexTimeOutLayout 出网布局：本地时区 naive 日期时间（标准 §五.4——跨时区
// 需求出现时按正本立项统一 +08:00 后缀或 UTC，本形态是现行契约）。
const flexTimeOutLayout = "2006-01-02T15:04:05"

func (t *FlexTime) UnmarshalJSON(b []byte) error {
	s := strings.Trim(string(b), `"`)
	if s == "null" || s == "" {
		t.Time = time.Time{}
		return nil
	}
	var err error
	for _, layout := range flexTimeLayouts {
		var v time.Time
		if v, err = time.ParseInLocation(layout, s, time.Local); err == nil {
			t.Time = v
			return nil
		}
	}
	return fmt.Errorf("invalid time %q: want ISO-8601 (RFC3339 or timezone-free)", s)
}

func (t FlexTime) MarshalJSON() ([]byte, error) {
	if t.Time.IsZero() {
		return []byte("null"), nil
	}
	return json.Marshal(t.In(time.Local).Format(flexTimeOutLayout))
}

// TimePtr 转为存储侧 *time.Time（nil/零值 → nil）。
func (t *FlexTime) TimePtr() *time.Time {
	if t == nil || t.Time.IsZero() {
		return nil
	}
	v := t.Time
	return &v
}
