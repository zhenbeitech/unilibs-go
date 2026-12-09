package query

import (
	"strings"
	"testing"
)

// Describe 是 ListSpec 的文档投影（标准 §十二.3 三件套）：声明即文档，
// 输出确定性（selector/列名字典序、算子固定展示序）——同 spec 恒同文案，
// 可直接锁进 OpenAPI description。
func TestDescribe(t *testing.T) {
	spec := userSpec()
	spec.FieldNotes = map[string]string{"type": "组合伪字段：teacher/assistant/student"}
	got := spec.Describe()

	wantLines := []string{
		"查询协议：q=搜索（自由文本），filter=RSQL 子集过滤（AND 用 ;、OR 用 ,、括号分组），sort=排序（- 前缀降序）。",
		"分页：offset 模式（page/size，1-based，size 缺省 20 上限 100、越界钳制不报错）。",
		"q 命中字段：name、phone_number。",
		"filter 可用 selector 与算子（未知 selector 或违禁算子 → 400）：",
		"  - name：==、!=、==*x*",
		"  - created_at：=gt=、=ge=、=lt=、=le=",
		"  - type：==、!=、=in=、=out=（组合伪字段：teacher/assistant/student）",
		"sort 可用字段：created_at、id、name；默认排序：-id。",
	}
	for _, want := range wantLines {
		if !strings.Contains(got, want) {
			t.Errorf("Describe 缺行 %q\n--- got ---\n%s", want, got)
		}
	}
	// 全量行数 = 头 1 + 分页 1 + q 1 + filter 头 1 + selector 6 + sort 1（多断言防夹带）
	if lines := strings.Count(got, "\n"); lines != 11 {
		t.Fatalf("want 11 lines, got %d:\n%s", lines, got)
	}
}

func TestDescribeEmptySpec(t *testing.T) {
	// 无 q/无 filter 声明：显式说「不支持」而不是静默缺段（契约面自证）
	got := (&ListSpec{Sortable: map[string]string{"id": "id"}, DefaultSort: "-id"}).Describe()
	if !strings.Contains(got, "q：不支持") || !strings.Contains(got, "filter：不支持") {
		t.Fatalf("empty spec must state unsupported explicitly:\n%s", got)
	}
	if !strings.Contains(got, "默认排序：-id") {
		t.Fatalf("default sort line missing:\n%s", got)
	}
	if (*ListSpec)(nil).Describe() != "" {
		t.Fatal("nil spec → empty string")
	}
}

// §十二.3：cursor 模式启用与否必须标注进 description——CursorMode 声明位
// 驱动 Describe 的分页行，offset/cursor 两形态互斥输出。
func TestDescribeCursorMode(t *testing.T) {
	spec := userSpec()
	spec.CursorMode = true
	got := spec.Describe()
	if !strings.Contains(got, "分页：cursor 模式") || strings.Contains(got, "offset 模式") {
		t.Fatalf("cursor mode line:\n%s", got)
	}
	if !strings.Contains(got, "唯一列兜底") {
		t.Fatalf("cursor line must mention unique tiebreaker:\n%s", got)
	}
}
