package rsql

// RsqlValues 是 RSQL filter 里单个 selector 的取值集编译产物（Kotlin RsqlValues）：
// `==/=in=` → Include，`!=/=out=` → Exclude。仓储层 wire 为 `in(include)` +
// `notIn(exclude)`，对开放值域（字符串列）与封闭值域（枚举列）均精确；
// 一般在 Visitor 形态的 adapter 里随 includePolarity 语义累积。

// RsqlValues 去重保序（Kotlin LinkedHashSet 语义）。
type RsqlValues[T comparable] struct {
	Include []T
	Exclude []T
}

// NoValues 空取值集（Kotlin RsqlValues.none）。
func NoValues[T comparable]() RsqlValues[T] { return RsqlValues[T]{} }

// IsEmpty 表示该 selector 无任何约束。
func (v RsqlValues[T]) IsEmpty() bool { return len(v.Include) == 0 && len(v.Exclude) == 0 }

// Merge 与另一取值集合并（同 selector 多次约束 AND 语义下的并集归并）。
func (v RsqlValues[T]) Merge(other RsqlValues[T]) RsqlValues[T] {
	if other.IsEmpty() {
		return v
	}
	return RsqlValues[T]{
		Include: unionOrdered(v.Include, other.Include),
		Exclude: unionOrdered(v.Exclude, other.Exclude),
	}
}

func unionOrdered[T comparable](a, b []T) []T {
	seen := make(map[T]struct{}, len(a)+len(b))
	out := make([]T, 0, len(a)+len(b))
	for _, s := range append(append([]T{}, a...), b...) {
		if _, dup := seen[s]; dup {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}
