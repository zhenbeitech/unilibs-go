package api_test

// EIAM 批次二纯函数面测试：tier 路由准入助手（段精确匹配/守卫）与数据范围
// 枚举（严格/宽容解析、多角色聚合取最宽）。

import (
	"errors"
	"testing"

	api "code.zhenbei.tech/unilibs/iam/api"
)

func TestTierURLPrefix(t *testing.T) {
	cases := map[api.Tier]string{
		api.TierPlatform:   "/platform",
		api.TierEnterprise: "/enterprise",
		api.TierWorkspace:  "/workspace",
		api.TierUser:       "/user",
		api.Tier("wecom"):  "", // 未知层级无专属前缀
		api.Tier(""):       "",
	}
	for tier, want := range cases {
		if got := tier.URLPrefix(); got != want {
			t.Fatalf("URLPrefix(%q) = %q, want %q", tier, got, want)
		}
	}
}

// TestTierMatchPathSegmentExact 锁定段精确匹配：绝不用朴素 HasPrefix——
// /user 前缀不得放行 /users、/userish（典范 F25 事故的反面锁定）。
func TestTierMatchPathSegmentExact(t *testing.T) {
	user := api.TierUser
	trues := []string{"/user", "/user/profile", "/user/profile/edit"}
	falses := []string{"", "/", "/users", "/userish", "/User", "user", "/platform"}
	for _, p := range trues {
		if !user.MatchPath(p) {
			t.Fatalf("MatchPath(%q) = false, want true", p)
		}
	}
	for _, p := range falses {
		if user.MatchPath(p) {
			t.Fatalf("MatchPath(%q) = true, want false", p)
		}
	}
	if api.Tier("").MatchPath("/user") || api.Tier("wecom").MatchPath("/wecom/hook") {
		t.Fatalf("空/未知 tier 必须恒 false")
	}
	// 段精确：/platform 不被 /platformx 混入。
	if api.TierPlatform.MatchPath("/platformx") {
		t.Fatalf("segment-exact violated")
	}
}

func TestRequireTier(t *testing.T) {
	// 无会话身份 → 401（含 nil receiver 安全）。
	var p *api.Principal
	if err := p.RequireTier(api.TierUser); !errors.Is(err, api.ErrUnauthorized) {
		t.Fatalf("nil principal = %v, want 401", err)
	}
	if err := (&api.Principal{}).RequireTier(api.TierUser); !errors.Is(err, api.ErrUnauthorized) {
		t.Fatalf("no-id principal = %v, want 401", err)
	}
	// 受众不符 → 403。
	ent := &api.Principal{Identity: api.Identity{ID: "u1"}, Tier: "enterprise"}
	if err := ent.RequireTier(api.TierPlatform); !errors.Is(err, api.ErrForbidden) {
		t.Fatalf("mismatch = %v, want 403", err)
	}
	// 严格相等：空 tier（内核会话）不匹配任何层级（含 TierUser）——fail-closed。
	kernel := &api.Principal{Identity: api.Identity{ID: "u1"}}
	if err := kernel.RequireTier(api.TierUser); !errors.Is(err, api.ErrForbidden) {
		t.Fatalf("kernel session vs TierUser = %v, want 403", err)
	}
	// 匹配 → nil。
	if err := ent.RequireTier(api.TierEnterprise); err != nil {
		t.Fatalf("match = %v, want nil", err)
	}
}

func TestParseAndNormalizeDataScope(t *testing.T) {
	valid := []string{api.DataScopeAll, api.DataScopeDeptAndSub, api.DataScopeDeptOnly,
		api.DataScopeSelf, api.DataScopeCustom}
	for _, s := range valid {
		if got, err := api.ParseDataScope(s); err != nil || got != s {
			t.Fatalf("ParseDataScope(%q) = %q,%v", s, got, err)
		}
		if got := api.NormalizeDataScope(s); got != s {
			t.Fatalf("NormalizeDataScope(%q) = %q, want passthrough", s, got)
		}
	}
	for _, s := range []string{"", "unknown", "ALL", "Dept_Only", "1"} {
		if _, err := api.ParseDataScope(s); err == nil {
			t.Fatalf("ParseDataScope(%q) 严格解析应报错", s)
		}
		if got := api.NormalizeDataScope(s); got != api.DataScopeAll {
			t.Fatalf("NormalizeDataScope(%q) = %q, want all", s, got)
		}
	}
}

// TestParseDataScopeDeptAlias Kotlin wire 值 "dept"（DataScope DEPT("dept")，
// kit 值集定版）是 kit "dept_only" 的入网别名：跨栈互认（Kotlin 端发 "dept"
// 不再 Parse 失败 → 400），但返回值一律规范化为 "dept_only"——kit 内部与出网
// 不出现 "dept" 字面值，既有五值行为零变化。
func TestParseDataScopeDeptAlias(t *testing.T) {
	got, err := api.ParseDataScope("dept")
	if err != nil || got != api.DataScopeDeptOnly {
		t.Fatalf(`ParseDataScope("dept") = %q,%v, want "dept_only",nil`, got, err)
	}
	if got := api.NormalizeDataScope("dept"); got != api.DataScopeDeptOnly {
		t.Fatalf(`NormalizeDataScope("dept") = %q, want "dept_only"`, got)
	}
	// 规范化别名参与聚合：不再按未知值兜底 all，而是 dept_only 口径。
	if m := api.MostPermissive([]*api.RoleScope{{Scope: "dept"}}); m.Scope != api.DataScopeDeptOnly {
		t.Fatalf(`MostPermissive(["dept"]) = %q, want dept_only`, m.Scope)
	}
	if m := api.MostPermissive([]*api.RoleScope{{Scope: "dept"}, {Scope: "self"}}); m.Scope != api.DataScopeDeptOnly {
		t.Fatalf(`MostPermissive(["dept","self"]) = %q, want dept_only`, m.Scope)
	}
	if m := api.MostPermissive([]*api.RoleScope{{Scope: "dept"}, {Scope: "dept_and_sub"}}); m.Scope != api.DataScopeDeptAndSub {
		t.Fatalf(`MostPermissive(["dept","dept_and_sub"]) = %q, want dept_and_sub`, m.Scope)
	}
	// 反方向不认：kit wire 值 "dept_only" 是 Kotlin 侧 fromCode 不认的值
	// （两侧差异见 README 跨栈对齐表），Go 侧解析自身五值不变。
	for _, s := range []string{"DEPT", "Dept", "dept_"} {
		if _, err := api.ParseDataScope(s); err == nil {
			t.Fatalf("ParseDataScope(%q) 不应变别名（仅精确 \"dept\"）", s)
		}
	}
}

func TestMostPermissive(t *testing.T) {
	rs := func(scope string, ids ...string) *api.RoleScope {
		return &api.RoleScope{Scope: scope, OrgIDs: ids}
	}
	cases := []struct {
		name   string
		in     []*api.RoleScope
		want   string
		wantID []string
	}{
		{"空集 → all", nil, "all", nil},
		{"任一角色无配置(nil) → all", []*api.RoleScope{rs("self"), nil}, "all", nil},
		{"任一角色无配置(空 scope) → all", []*api.RoleScope{rs("")}, "all", nil},
		{"任一 all → all", []*api.RoleScope{rs("all"), rs("self")}, "all", nil},
		{"未知值按缺省兜底 → all", []*api.RoleScope{rs("bogus"), rs("self")}, "all", nil},
		{"单 self → self", []*api.RoleScope{rs("self")}, "self", nil},
		{"self+dept_only → dept_only", []*api.RoleScope{rs("self"), rs("dept_only")}, "dept_only", nil},
		{"宽度排序 → dept_and_sub", []*api.RoleScope{rs("dept_only"), rs("dept_and_sub"), rs("self")}, "dept_and_sub", nil},
		{"全 custom → custom 并集", []*api.RoleScope{rs("custom", "b", "a"), rs("custom", "a", "c")}, "custom", []string{"a", "b", "c"}},
		{"custom+self → custom 并集（规则 4 例外）", []*api.RoleScope{rs("custom", "x"), rs("self")}, "custom", []string{"x"}},
		{"custom 与显式部门范围混合 → 显式优先", []*api.RoleScope{rs("custom", "x"), rs("dept_only")}, "dept_only", nil},
		{"custom+dept_and_sub → dept_and_sub", []*api.RoleScope{rs("custom", "x"), rs("dept_and_sub")}, "dept_and_sub", nil},
	}
	for _, c := range cases {
		got := api.MostPermissive(c.in)
		if got == nil || got.Scope != c.want {
			t.Fatalf("%s: MostPermissive = %+v, want scope %q", c.name, got, c.want)
		}
		if len(got.OrgIDs) != len(c.wantID) {
			t.Fatalf("%s: OrgIDs = %v, want %v", c.name, got.OrgIDs, c.wantID)
		}
		for i := range c.wantID {
			if got.OrgIDs[i] != c.wantID[i] {
				t.Fatalf("%s: OrgIDs = %v, want %v", c.name, got.OrgIDs, c.wantID)
			}
		}
	}
}
