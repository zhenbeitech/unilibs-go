package rsql

import "testing"

func TestRsqlValues(t *testing.T) {
	if v := NoValues[string](); !v.IsEmpty() {
		t.Fatal("NoValues should be empty")
	}
	v := NoValues[string]()
	v = v.Merge(RsqlValues[string]{Include: []string{"a", "b"}})
	v = v.Merge(RsqlValues[string]{Include: []string{"b", "c"}, Exclude: []string{"x"}})
	// 并集归并 + 去重保序（LinkedHashSet 语义）
	if len(v.Include) != 3 || v.Include[0] != "a" || v.Include[2] != "c" {
		t.Fatalf("include = %v", v.Include)
	}
	if len(v.Exclude) != 1 || v.Exclude[0] != "x" {
		t.Fatalf("exclude = %v", v.Exclude)
	}
	if v.IsEmpty() {
		t.Fatal("merged values not empty")
	}
	// 合并空集 = 原样
	same := v.Merge(NoValues[string]())
	if len(same.Include) != 3 || len(same.Exclude) != 1 {
		t.Fatalf("merge empty = %+v", same)
	}
}
