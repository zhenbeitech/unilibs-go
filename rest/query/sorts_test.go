package query

import "testing"

func TestParseSorts(t *testing.T) {
	sortable := map[string]string{"created_at": "created_at", "name": "name", "id": "id"}
	specs, err := ParseSorts("created_at,-name", sortable)
	if err != nil || len(specs) != 2 ||
		specs[0] != (SortSpec{Selector: "created_at"}) || specs[1] != (SortSpec{Selector: "name", Desc: true}) {
		t.Fatalf("ParseSorts = %+v err=%v", specs, err)
	}
	// 空白 → nil（端点默认排序由调用方补齐）
	if specs, err := ParseSorts("  ", sortable); specs != nil || err != nil {
		t.Fatalf("blank sort = %+v err=%v", specs, err)
	}
	// 空段 / 未知字段（文案与 Kotlin 正本逐字对齐）
	if _, err := ParseSorts("name,,", sortable); err == nil || err.Error() != "sort field must not be blank" {
		t.Fatalf("blank segment err = %v", err)
	}
	if _, err := ParseSorts("bogus", sortable); err == nil || err.Error() != "Unknown sort field: bogus" {
		t.Fatalf("unknown field err = %v", err)
	}
}
