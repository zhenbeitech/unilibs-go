package api

import (
	"context"
	"fmt"
	"sort"
)

// DataScope 是 kit 自定的五值小写字符串（取值集与远端身份服务端的
// DataScopeEnum 同源：ALL/DEPT_AND_SUB/DEPT_ONLY/SELF/CUSTOM）。注意远端
// 消费面 wire 是 Int level（实现恒 1）而非小写字符串；kit 小写与 Int(1-5)
// 的映射留待远端细粒度数据权限落地时定义（远端模式恒 all，不跨界）。
// 跨栈值名差异：Kotlin unilibs-iam 的部门档 wire 是 "dept"（kit/远端服务端
// 是 "dept_only"），入网经 ParseDataScope 别名规范化（详见 iam/README 对齐表）。
type DataScope = string

const (
	DataScopeAll        = "all"          // 全部（level 1，缺省兜底）
	DataScopeDeptAndSub = "dept_and_sub" // 本部门及子部门（2）
	DataScopeDeptOnly   = "dept_only"    // 仅本部门（3）
	DataScopeSelf       = "self"         // 仅本人（4）
	DataScopeCustom     = "custom"       // 自定义部门集合（5，配 OrgIDs）
)

// RoleScope 是一个角色的数据范围配置（scope=custom 时 OrgIDs 非空）。
type RoleScope struct {
	Scope  string   `json:"scope"`             // DataScope 五值之一
	OrgIDs []string `json:"org_ids,omitempty"` // scope=custom 时的部门 id 集
}

// ParseDataScope 严格解析（未知/空 → 错误，入网校验用）。"dept" 是 Kotlin 侧
// wire 值（unilibs-iam DataScope DEPT("dept")，kit 值集定版）的入网别名：
// 跨栈互认（Kotlin 端发 "dept" 不再 Parse 失败 → 400），返回值一律规范化为
// "dept_only"——kit 内部与出网不出现 "dept" 字面值，既有五值行为零变化
// （反向差异：Kotlin fromCode 不认 kit 的 "dept_only"，跨栈对齐见 iam/README）。
func ParseDataScope(s string) (string, error) {
	if s == "dept" {
		return DataScopeDeptOnly, nil
	}
	switch s {
	case DataScopeAll, DataScopeDeptAndSub, DataScopeDeptOnly, DataScopeSelf, DataScopeCustom:
		return s, nil
	}
	return "", fmt.Errorf("iam/api: 未知数据范围 %q", s)
}

// NormalizeDataScope 宽容解析（空/未知 → all，读侧与旧会话向前兼容；"dept"
// 别名同样规范化为 "dept_only"）。
func NormalizeDataScope(s string) string {
	got, err := ParseDataScope(s)
	if err != nil {
		return DataScopeAll
	}
	return got
}

// MostPermissive 多角色聚合取最宽（缺省兜底 all；DESIGN-EIAM §2.3）：
//  1. 空集/任一角色无配置（nil 或空 scope）→ all；
//  2. 任一 all（含未知值，按缺省兜底）→ all；
//  3. 否则取最宽非 custom：dept_and_sub > dept_only > self；
//  4. 仅当全部有效角色为 custom（或 custom+self）时聚合为 custom（OrgIDs 并集）。
//     custom 不与显式部门范围（dept_*）混合：混合时显式范围优先（宽度可判定优先）。
func MostPermissive(scopes []*RoleScope) *RoleScope {
	if len(scopes) == 0 {
		return &RoleScope{Scope: DataScopeAll}
	}
	rank := map[string]int{DataScopeSelf: 1, DataScopeDeptOnly: 2, DataScopeDeptAndSub: 3}
	best := ""
	hasCustom := false
	var customIDs []string
	for _, s := range scopes {
		if s == nil || s.Scope == "" {
			return &RoleScope{Scope: DataScopeAll} // 任一角色无配置 → all
		}
		scope, perr := ParseDataScope(s.Scope) // "dept" 别名在此规范化为 dept_only
		if perr != nil || scope == DataScopeAll {
			return &RoleScope{Scope: DataScopeAll} // 未知值按缺省兜底 → all
		}
		if scope == DataScopeCustom {
			hasCustom = true
			customIDs = append(customIDs, s.OrgIDs...)
			continue
		}
		if rank[scope] > rank[best] {
			best = scope
		}
	}
	// custom 与 self 同现按规则 4 归 custom；与显式部门范围混合按"显式优先"归 best。
	if hasCustom && (best == "" || best == DataScopeSelf) {
		return &RoleScope{Scope: DataScopeCustom, OrgIDs: dedupeSorted(customIDs)}
	}
	if best != "" {
		return &RoleScope{Scope: best}
	}
	return &RoleScope{Scope: DataScopeAll} // 不可达（防御性兜底）
}

func dedupeSorted(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

// RoleScopeStore 是"角色 → 数据范围"存储（角色定义仍在 PermissionRegistry，
// 范围是角色的补充属性）。
type RoleScopeStore interface {
	// Set 写角色的数据范围配置；scope 为 nil 时清除该角色的配置（回到缺省 all）。
	Set(ctx context.Context, roleName string, scope *RoleScope) error
	// Get 读角色的数据范围配置；缺 → ErrNotFound（= 无配置，缺省 all）。
	Get(ctx context.Context, roleName string) (*RoleScope, error)
	// Effective 聚合 roleNames 取最宽（空角色集 → all；任一角色无配置 → all）。
	Effective(ctx context.Context, roleNames []string) (*RoleScope, error)
}

// DataScopeResolver 把冻结的 scope 翻译为"可见 identity id 集合"（每请求执行点，
// 不进 SQL 拦截器）。返回 nil = 不过滤（all），空切片 = 空集——严格区分。
// 组织层未装配时宿主拿到 nil resolver → 放行不崩（可缺席依赖）。
type DataScopeResolver interface {
	VisibleIdentityIDs(ctx context.Context, tenantCode, viewerIdentityID string, scope *RoleScope) ([]string, error)
}
