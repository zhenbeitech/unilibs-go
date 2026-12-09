package rsql

// 字段描述符（自 query 的 spec.go 下放，2026-10-27 rsql 拆包）：AST 叶子在
// 解析期即持有 FieldSpec 做白名单校验与字面量预转换，故描述符归属文法引擎；
// 声明式组装（ListSpec）在姊妹包 query，经 fields map 引用本类型。

// FieldKind 决定字面量的类型校验方式与绑定类型。
type FieldKind int

const (
	KindString FieldKind = iota
	KindNumber
	KindTime
	KindBool
)

// FieldSpec 声明一个可过滤 selector：单列字段给 Column，跨列组合字段（如 users 的
// type → is_teacher/is_assistant）给 Compute，二选一。Ops 是 operator 白名单
// （归一算子码：eq/ne/in/out/contains/gt/ge/lt/le；==*x* 归一为 contains）。
type FieldSpec struct {
	Column string
	Kind   FieldKind
	Ops    []string
	// Compute 自定义编译（伪字段/组合字段），返回参数化条件。
	Compute func(op string, vals []string) (string, []any, error)
}
