package api

import "sort"

// RoleSuperAdmin 是内置超管角色：展开为注册表中的全部权限码。
const RoleSuperAdmin = "super_admin"

// PermissionRegistry 是"角色 → 权限码"的静态映射。
// 权限码与角色名都由宿主项目定义，模块只提供机制；super_admin 免注册，
// 直取已注册码的全集。动态授权走 localiam.RoleAssignmentStore + PermissionResolver。
type PermissionRegistry struct {
	roles map[string][]string
}

func NewPermissionRegistry() *PermissionRegistry {
	return &PermissionRegistry{roles: map[string][]string{}}
}

// RegisterRole 注册/覆盖一个角色的权限码集合。
func (r *PermissionRegistry) RegisterRole(name string, codes ...string) {
	if r.roles == nil {
		r.roles = map[string][]string{}
	}
	r.roles[name] = append([]string(nil), codes...)
}

// CodesOf 把角色集展开为去重排序的权限码并集。
func (r *PermissionRegistry) CodesOf(roleNames []string) []string {
	if r == nil {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	add := func(code string) {
		if code != "" && !seen[code] {
			seen[code] = true
			out = append(out, code)
		}
	}
	for _, name := range roleNames {
		if name == RoleSuperAdmin {
			for _, codes := range r.roles {
				for _, code := range codes {
					add(code)
				}
			}
			continue
		}
		for _, code := range r.roles[name] {
			add(code)
		}
	}
	sort.Strings(out)
	return out
}
