package base

import "testing"

func TestSplitSQL(t *testing.T) {
	script := `-- 注释行随下一条语句提交
CREATE TABLE a (id int);

CREATE TABLE b (
  name text  -- 行内注释不算语句结束
);

`
	got := SplitSQL(script)
	if len(got) != 2 {
		t.Fatalf("want 2 stmts, got %d: %q", len(got), got)
	}
	// 注释行随下一条语句一起提交（SplitSQL 约定）
	if want := "-- 注释行随下一条语句提交\nCREATE TABLE a (id int)"; got[0] != want {
		t.Errorf("stmt[0] = %q, want %q", got[0], want)
	}
	if got[1] != "CREATE TABLE b (\n  name text  -- 行内注释不算语句结束\n)" {
		t.Errorf("stmt[1] = %q", got[1])
	}
}
