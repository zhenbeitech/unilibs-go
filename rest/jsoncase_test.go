package rest

import (
	"encoding/json"
	"reflect"
	"testing"
)

func TestCamelToSnake(t *testing.T) {
	cases := []struct{ in, want string }{
		{"hotelName", "hotel_name"},
		{"hotelID", "hotel_id"},
		{"URL", "url"},
		{"URLPath", "url_path"},
		{"poiId", "poi_id"},
		{"checkInDate", "check_in_date"},
		{"line1Price", "line1_price"},
		{"foo_bar", "foo_bar"}, // 幂等：已是 snake
		{"fooBar_baz", "foo_bar_baz"},
		{"中文键", "中文键"}, // 无大小写原样
		{"", ""},
		{"A", "a"},
		{"distC", "dist_c"},
		{"s2bUrl", "s2b_url"},
	}
	for _, c := range cases {
		if got := CamelToSnake(c.in); got != c.want {
			t.Fatalf("CamelToSnake(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestSnakeKeysDeep(t *testing.T) {
	in := map[string]any{
		"hotelName": "王府井",
		"hotelID":   float64(71181644),
		"rooms": []any{
			map[string]any{"roomType": "大床房", "ratePlans": []any{map[string]any{"priceTotal": float64(300)}}},
		},
		"addr": map[string]any{"cityName": "上海"},
	}
	out := SnakeKeys(in).(map[string]any)
	want := map[string]any{
		"hotel_name": "王府井",
		"hotel_id":   float64(71181644),
		"rooms": []any{
			map[string]any{"room_type": "大床房", "rate_plans": []any{map[string]any{"price_total": float64(300)}}},
		},
		"addr": map[string]any{"city_name": "上海"},
	}
	if !reflect.DeepEqual(out, want) {
		t.Fatalf("deep: %#v", out)
	}
	// 不改输入
	if _, ok := in["hotelName"].(string); !ok {
		t.Fatal("input map must not be mutated")
	}
}

func TestSnakeKeysCollisionKeepsOriginals(t *testing.T) {
	// fooBar 与 foo_bar 并存 → 归一同名，冲突组保留原键（无序无关、不丢键）
	in := map[string]any{"fooBar": 1, "foo_bar": 2}
	out := SnakeKeys(in).(map[string]any)
	if len(out) != 2 || out["fooBar"] != 1 || out["foo_bar"] != 2 {
		t.Fatalf("collision group should keep originals: %#v", out)
	}
	// 归一结果撞上另一原键：camelBar→camel_bar 撞已有 camel_bar → camelBar 保留原键
	in = map[string]any{"camelBar": 1, "camel_bar": 2, "other": 3}
	out = SnakeKeys(in).(map[string]any)
	if out["camelBar"] != 1 || out["camel_bar"] != 2 || out["other"] != 3 {
		t.Fatalf("target-clash keeps original: %#v", out)
	}
	// 非冲突键正常归一
	in = map[string]any{"aB": 1}
	out = SnakeKeys(in).(map[string]any)
	if out["a_b"] != 1 || len(out) != 1 {
		t.Fatalf("no clash: %#v", out)
	}
}

func TestSnakeKeysScalarsAndNil(t *testing.T) {
	if got := SnakeKeys("x"); got != "x" {
		t.Fatal("scalar passthrough")
	}
	if got := SnakeKeys(nil); got != nil {
		t.Fatal("nil passthrough")
	}
	if got := SnakeKeys([]any{}); len(got.([]any)) != 0 {
		t.Fatal("empty slice")
	}
	// 整树往返 JSON：键全 snake
	raw := []byte(`{"hotelName":"H","tags":[{"tagId":1}],"nested":{"deepKey":{"leafX":true}}}`)
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(SnakeKeys(v))
	if err != nil {
		t.Fatal(err)
	}
	want := `{"hotel_name":"H","nested":{"deep_key":{"leaf_x":true}},"tags":[{"tag_id":1}]}`
	if string(b) != want {
		t.Fatalf("roundtrip = %s", b)
	}
}
