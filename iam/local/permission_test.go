package local_test

import (
	"reflect"
	"testing"

	api "code.zhenbei.tech/unilibs/iam/api"
)

func TestPermissionRegistry(t *testing.T) {
	reg := api.NewPermissionRegistry()
	reg.RegisterRole("teacher", "quiz:write", "course:write")
	reg.RegisterRole("assistant", "quiz:write")

	if got := reg.CodesOf([]string{"teacher"}); !reflect.DeepEqual(got, []string{"course:write", "quiz:write"}) {
		t.Fatalf("teacher codes = %v", got)
	}
	// 并集去重排序。
	if got := reg.CodesOf([]string{"assistant", "teacher"}); !reflect.DeepEqual(got, []string{"course:write", "quiz:write"}) {
		t.Fatalf("union codes = %v", got)
	}
	// 未知角色 → 空集。
	if got := reg.CodesOf([]string{"nope"}); len(got) != 0 {
		t.Fatalf("unknown role codes = %v, want empty", got)
	}
	// super_admin 展开为已注册码全集。
	if got := reg.CodesOf([]string{api.RoleSuperAdmin}); !reflect.DeepEqual(got, []string{"course:write", "quiz:write"}) {
		t.Fatalf("super admin codes = %v", got)
	}
	// 覆盖注册。
	reg.RegisterRole("teacher", "one:code")
	if got := reg.CodesOf([]string{"teacher"}); !reflect.DeepEqual(got, []string{"one:code"}) {
		t.Fatalf("overridden codes = %v", got)
	}
	// nil 注册表安全。
	var nilReg *api.PermissionRegistry
	if got := nilReg.CodesOf([]string{"teacher"}); got != nil {
		t.Fatalf("nil registry = %v", got)
	}
}
