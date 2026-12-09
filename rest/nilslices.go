package rest

// 响应 wire 纪律守卫（标准 §五.3/§六.4「响应集合字段恒为数组（空则 []，
// 不出 null）」）：Go 的 encoding/json 会把 nil 切片序列化为 null，而
// Kotlin/TS 家族由框架序列化层兜底——Go 侧靠契约 struct「记得初始化」是
// 纪律不是机制，必腐。本件把它落成可断言的守卫：反射扫描响应样例，报出
// 所有会出 null 的 nil 切片字段路径。信封（PageResult/CursorPage）构造
// 门面已内建归一，本件守的是信封之外的契约 struct 集合字段。
//
// 用法：消费方契约守卫测试对典型 Resp 样例断言——
//
//	if paths := rest.NilSlicePaths(sampleResp); len(paths) != 0 {
//	    t.Fatalf("nil 切片会序列化为 null（标准 §五.3/§六.4）：%v", paths)
//	}

import (
	"encoding"
	"encoding/json"
	"fmt"
	"reflect"
	"strconv"
	"strings"
)

// NilSlicePaths 反射扫描 v，返回所有 nil 切片字段的路径（如 "Items"、
// "Rows[2].Tags"、"Attrs[foo].Options"）。规则：
//   - 带 json:"-" 的字段跳过（不序列化）；未导出字段跳过（encoding/json 同样不序列化）；
//   - 实现 json.Marshaler / encoding.TextMarshaler 的值跳过（wire 产物自管，
//     内部表示不代表序列化形态——FlexTime、time.Time 等）；
//   - []byte 跳过（wire 形态是 base64 字符串，不是数组语义）；
//   - 指针/嵌套 struct/切片与数组元素/map 值全深度递归；nil 指针与 nil map
//     跳过（对象字段允许 null，标准 §五.3「object 允许 null」）；
//   - 只报 nil 切片，非 nil 空切片（[] 合规）不报。
//
// 空返回 = 合规；带 omitempty 的 nil 切片同样报（缺字段也不满足「恒为 []」，
// 响应集合字段不应配 omitempty）。
func NilSlicePaths(v any) []string {
	var out []string
	walkNilSlices(reflect.ValueOf(v), "", &out, map[uintptr]struct{}{})
	return out
}

var (
	jsonMarshalerType     = reflect.TypeOf((*json.Marshaler)(nil)).Elem()
	jsonTextMarshalerType = reflect.TypeOf((*encoding.TextMarshaler)(nil)).Elem()
)

func walkNilSlices(v reflect.Value, path string, out *[]string, visited map[uintptr]struct{}) {
	switch v.Kind() {
	case reflect.Invalid:
		return
	case reflect.Pointer, reflect.Interface:
		if v.IsNil() {
			return // nil 指针/接口：对象字段允许 null
		}
		if v.Kind() == reflect.Pointer {
			p := v.Pointer()
			if _, seen := visited[p]; seen {
				return // 环引用防死循环
			}
			visited[p] = struct{}{}
		}
		walkNilSlices(v.Elem(), path, out, visited)
	case reflect.Struct:
		if opaqueToJSON(v.Type()) {
			return
		}
		t := v.Type()
		for i := 0; i < t.NumField(); i++ {
			f := t.Field(i)
			if f.PkgPath != "" { // 未导出
				continue
			}
			name := strings.Split(f.Tag.Get("json"), ",")[0]
			if name == "-" {
				continue
			}
			if name == "" {
				name = f.Name
			}
			walkNilSlices(v.Field(i), joinFieldPath(path, name), out, visited)
		}
	case reflect.Slice:
		if opaqueToJSON(v.Type()) || isByteSlice(v.Type()) {
			return
		}
		if v.IsNil() {
			*out = append(*out, orRoot(path))
			return
		}
		for i := 0; i < v.Len(); i++ {
			walkNilSlices(v.Index(i), path+"["+strconv.Itoa(i)+"]", out, visited)
		}
	case reflect.Array:
		if isByteSlice(v.Type()) {
			return
		}
		for i := 0; i < v.Len(); i++ {
			walkNilSlices(v.Index(i), path+"["+strconv.Itoa(i)+"]", out, visited)
		}
	case reflect.Map:
		if v.IsNil() {
			return // 对象字段允许 null
		}
		iter := v.MapRange()
		for iter.Next() {
			key := fmt.Sprintf("%v", iter.Key().Interface())
			walkNilSlices(iter.Value(), path+"["+key+"]", out, visited)
		}
	}
}

// opaqueToJSON 序列化产物自管的类型（值或其指针实现 json.Marshaler /
// TextMarshaler）：内部表示不代表 wire 形态，不检查。
func opaqueToJSON(t reflect.Type) bool {
	ptr := reflect.PointerTo(t)
	return t.Implements(jsonMarshalerType) || ptr.Implements(jsonMarshalerType) ||
		t.Implements(jsonTextMarshalerType) || ptr.Implements(jsonTextMarshalerType)
}

func isByteSlice(t reflect.Type) bool {
	return t.Kind() == reflect.Slice && t.Elem().Kind() == reflect.Uint8
}

func joinFieldPath(path, name string) string {
	if path == "" {
		return name
	}
	return path + "." + name
}

func orRoot(path string) string {
	if path == "" {
		return "(root)"
	}
	return path
}
