package local

import (
	"context"
	"errors"
	"sort"

	api "code.zhenbei.tech/unilibs/iam/api"
)

// Engine 的 api.OrgService 实现（批次二：组织架构，DESIGN-EIAM §2.6/§4.7）。
// 全量平铺载入内存后判定（企业内组织量级小）：
// 同名冲突域 = 同父下 name 重复 → 409（不同分支可同名）；父节点必须存在且
// 同租户（跨租户 → 400）；MoveOrg 沿 parent 链上溯判环（含"移到自身子树"
// → 400）；DeleteOrg 仅叶子（无子节点且无成员）→ 否则 409。
// 未装配 org 存储 → 501（与 AssignRoles 未装角色存储同款先例）。

// orgDisabled 未装配 org 域时的统一 501。
func (e *Engine) orgDisabled() error { return api.ErrNotImplemented }

// 接口满足是静态的：装配与否由方法运行时行为表达（501/真实实现）。
var _ api.OrgService = (*Engine)(nil)

// loadOrgTree 平铺载入租户全部节点，返回节点表（守卫判定的内存事实源）。
func (e *Engine) loadOrgTree(ctx context.Context, tenantCode string) (map[string]*api.Org, error) {
	list, err := e.orgs.ListByTenant(ctx, tenantCode)
	if err != nil {
		return nil, err
	}
	tree := make(map[string]*api.Org, len(list))
	for _, o := range list {
		tree[o.ID] = o
	}
	return tree, nil
}

// siblingNameTaken 同名冲突域 = 同父节点下 name 重复（excludeID 排除自身，
// 供改名检查）；不同分支可同名。
func siblingNameTaken(tree map[string]*api.Org, parentID, name, excludeID string) bool {
	for _, o := range tree {
		if o.ID != excludeID && o.ParentID == parentID && o.Name == name {
			return true
		}
	}
	return false
}

// CreateOrg 建节点：父节点必须存在且同租户（跨租户/父缺 → 400）；name 必填；
// 同父下同名 → 409。
func (e *Engine) CreateOrg(ctx context.Context, req *api.OrgRequest) (*api.Org, error) {
	if e.orgs == nil || e.orgMembers == nil {
		return nil, e.orgDisabled()
	}
	if req == nil || req.TenantCode == "" || req.Name == "" {
		return nil, api.ErrBadRequest
	}
	tree, err := e.loadOrgTree(ctx, req.TenantCode)
	if err != nil {
		return nil, err
	}
	if req.ParentID != "" {
		parent, ok := tree[req.ParentID]
		if !ok || parent.TenantCode != req.TenantCode {
			return nil, api.NewError(400, "iam: 父节点不存在或不属于目标租户")
		}
	}
	if siblingNameTaken(tree, req.ParentID, req.Name, "") {
		return nil, api.ErrConflict
	}
	org := &api.Org{ID: api.NewUUID(), TenantCode: req.TenantCode, ParentID: req.ParentID,
		Name: req.Name, Code: req.Code, SortOrder: req.SortOrder, Status: api.OrgStatusActive}
	if err := e.orgs.Create(ctx, org); err != nil {
		return nil, err
	}
	return org, nil
}

// UpdateOrg 白名单局部更新（name/code/sort_order/status）；改名落入同父同名
// 冲突域 → 409；status 仅 active|disabled。
func (e *Engine) UpdateOrg(ctx context.Context, orgID string, req *api.OrgUpdate) (*api.Org, error) {
	if e.orgs == nil || e.orgMembers == nil {
		return nil, e.orgDisabled()
	}
	if req == nil {
		return nil, api.ErrBadRequest
	}
	org, err := e.orgs.Get(ctx, orgID)
	if err != nil {
		return nil, err
	}
	fields := map[string]any{}
	if req.Name != nil {
		if *req.Name == "" {
			return nil, api.ErrBadRequest
		}
		tree, err := e.loadOrgTree(ctx, org.TenantCode)
		if err != nil {
			return nil, err
		}
		if siblingNameTaken(tree, org.ParentID, *req.Name, orgID) {
			return nil, api.ErrConflict
		}
		fields["name"] = *req.Name
	}
	if req.Code != nil {
		fields["code"] = *req.Code
	}
	if req.SortOrder != nil {
		fields["sort_order"] = *req.SortOrder
	}
	if req.Status != nil {
		if *req.Status != api.OrgStatusActive && *req.Status != api.OrgStatusDisabled {
			return nil, api.ErrBadRequest
		}
		fields["status"] = *req.Status
	}
	if len(fields) > 0 {
		if err := e.orgs.Update(ctx, orgID, fields); err != nil {
			return nil, err
		}
	}
	return e.orgs.Get(ctx, orgID)
}

// MoveOrg 移动子树：newParent 必须存在且同租户（根移动传空串）；沿新父的
// parent 链上溯判环——链上出现自身即"移到自身子树"→ 400；落入新父同名冲突
// 域 → 409。
func (e *Engine) MoveOrg(ctx context.Context, orgID, newParentID string) (*api.Org, error) {
	if e.orgs == nil || e.orgMembers == nil {
		return nil, e.orgDisabled()
	}
	if orgID == "" || orgID == newParentID {
		return nil, api.ErrBadRequest
	}
	org, err := e.orgs.Get(ctx, orgID)
	if err != nil {
		return nil, err
	}
	tree, err := e.loadOrgTree(ctx, org.TenantCode)
	if err != nil {
		return nil, err
	}
	if newParentID != "" {
		parent, ok := tree[newParentID]
		if !ok || parent.TenantCode != org.TenantCode {
			return nil, api.NewError(400, "iam: 新父节点不存在或不属于目标租户")
		}
		// 上溯判环：从新父沿 parent 链走到根（含根节点本身），途中出现自身
		// = 移到自身/自身子树（根节点 ParentID 为空，tree[""] 查得 nil 终止）。
		for cur := parent; cur != nil; cur = tree[cur.ParentID] {
			if cur.ID == orgID {
				return nil, api.NewError(400, "iam: 不能把节点移动到自身或其子树下")
			}
		}
		if siblingNameTaken(tree, newParentID, org.Name, orgID) {
			return nil, api.ErrConflict
		}
	} else if siblingNameTaken(tree, "", org.Name, orgID) {
		return nil, api.ErrConflict // 移根同样入根域同名检查
	}
	if err := e.orgs.Update(ctx, orgID, map[string]any{"parent_id": newParentID}); err != nil {
		return nil, err
	}
	return e.orgs.Get(ctx, orgID)
}

// DeleteOrg 仅叶子（无子节点且无成员）→ 否则 409。
func (e *Engine) DeleteOrg(ctx context.Context, orgID string) error {
	if e.orgs == nil || e.orgMembers == nil {
		return e.orgDisabled()
	}
	if orgID == "" {
		return api.ErrBadRequest
	}
	org, err := e.orgs.Get(ctx, orgID)
	if err != nil {
		return err
	}
	tree, err := e.loadOrgTree(ctx, org.TenantCode)
	if err != nil {
		return err
	}
	for _, o := range tree {
		if o.ParentID == orgID {
			return api.NewError(409, "iam: 节点仍有子节点，不能删除")
		}
	}
	members, err := e.orgMembers.ListMembers(ctx, orgID)
	if err != nil {
		return err
	}
	if len(members) > 0 {
		return api.NewError(409, "iam: 节点仍有成员，不能删除")
	}
	return e.orgs.Delete(ctx, orgID)
}

// ListOrgs 平铺返回租户全部节点（树由前端拼装）。
func (e *Engine) ListOrgs(ctx context.Context, tenantCode string) ([]*api.Org, error) {
	if e.orgs == nil || e.orgMembers == nil {
		return nil, e.orgDisabled()
	}
	if tenantCode == "" {
		return nil, api.ErrBadRequest
	}
	return e.orgs.ListByTenant(ctx, tenantCode)
}

// SetOrgMembers 整体替换节点成员：节点必须存在；
// identityIDs 逐个校验归属节点同租户（活跃成员关系），跨租户挂人 → 400。
func (e *Engine) SetOrgMembers(ctx context.Context, orgID string, identityIDs []string) error {
	if e.orgs == nil || e.orgMembers == nil {
		return e.orgDisabled()
	}
	if orgID == "" {
		return api.ErrBadRequest
	}
	org, err := e.orgs.Get(ctx, orgID)
	if err != nil {
		if errors.Is(err, api.ErrNotFound) {
			return api.NewError(404, "iam: 组织节点不存在")
		}
		return err
	}
	return e.orgMembers.Replace(ctx, orgID, identityIDs, org.TenantCode)
}

// ListOrgMembers 列出节点当前挂载成员。
func (e *Engine) ListOrgMembers(ctx context.Context, orgID string) ([]api.OrgMember, error) {
	if e.orgs == nil || e.orgMembers == nil {
		return nil, e.orgDisabled()
	}
	if orgID == "" {
		return nil, api.ErrBadRequest
	}
	return e.orgMembers.ListMembers(ctx, orgID)
}

// OrgDataScopeResolver 把冻结的数据范围翻译为"可见 identity id 集合"
// （api.DataScopeResolver 的 local 实现，§4.7）：全量平铺载入内存后判定。
// 返回 nil = 不过滤（all），空切片 = 空集——严格区分。
type OrgDataScopeResolver struct {
	orgs       api.OrgStore
	orgMembers api.OrgMemberStore
}

func NewOrgDataScopeResolver(orgs api.OrgStore, m api.OrgMemberStore) *OrgDataScopeResolver {
	return &OrgDataScopeResolver{orgs: orgs, orgMembers: m}
}

// VisibleIdentityIDs 可见集计算（§4.7）：
//   - all / scope 为 nil → nil（不过滤）；
//   - self → [viewerIdentityID]；
//   - dept_only → 与 viewer 共享任一同租户活跃节点的成员集；
//   - dept_and_sub → viewer 所在节点的子树（BFS）内全部成员；
//   - custom → scope.OrgIDs 指定节点（含各自子树）的成员并集；
//   - viewer 无任何组织挂载 → 仅 all 下全量可见（其余 scope——含 custom——
//     只见本人，fail-closed）；
//   - 停用（active=false）的成员关系不参与可见范围。
func (r *OrgDataScopeResolver) VisibleIdentityIDs(ctx context.Context, tenantCode, viewerIdentityID string, scope *api.RoleScope) ([]string, error) {
	if scope != nil && scope.Scope != "" {
		// "dept" 别名（Kotlin wire）规范化为 dept_only 再分派（Parse 失败的
		// 未知值保持原样，落 default 分支只见本人——fail-closed 口径不变）。
		if normalized, err := api.ParseDataScope(scope.Scope); err == nil {
			scope = &api.RoleScope{Scope: normalized, OrgIDs: scope.OrgIDs}
		}
	}
	if scope == nil || scope.Scope == "" || api.NormalizeDataScope(scope.Scope) == api.DataScopeAll {
		return nil, nil // 不过滤
	}
	if scope.Scope == api.DataScopeSelf {
		return []string{viewerIdentityID}, nil
	}
	list, err := r.orgs.ListByTenant(ctx, tenantCode)
	if err != nil {
		return nil, err
	}
	children := map[string][]string{}
	for _, o := range list {
		children[o.ParentID] = append(children[o.ParentID], o.ID)
	}
	viewerOrgs, err := r.orgMembers.ListOrgsOfIdentity(ctx, tenantCode, viewerIdentityID)
	if err != nil {
		return nil, err
	}
	if len(viewerOrgs) == 0 {
		// 未挂组织节点的员工仅在 all 下全量可见（§4.7：其余 scope 只见本人）。
		return []string{viewerIdentityID}, nil
	}
	var roots []string
	switch scope.Scope {
	case api.DataScopeDeptOnly, api.DataScopeDeptAndSub:
		roots = viewerOrgs
	case api.DataScopeCustom:
		roots = scope.OrgIDs
	default:
		return []string{viewerIdentityID}, nil
	}
	// BFS 收集子树节点集（dept_only 不下探：roots 即节点集）。
	nodes := map[string]bool{}
	queue := append([]string(nil), roots...)
	if scope.Scope == api.DataScopeDeptAndSub || scope.Scope == api.DataScopeCustom {
		for len(queue) > 0 {
			n := queue[0]
			queue = queue[1:]
			if nodes[n] {
				continue
			}
			nodes[n] = true
			queue = append(queue, children[n]...)
		}
	} else {
		for _, n := range queue {
			nodes[n] = true
		}
	}
	// 汇总节点集上的活跃成员；去重排序保证输出稳定。
	seen := map[string]bool{}
	var out []string
	for orgID := range nodes {
		members, err := r.orgMembers.ListMembers(ctx, orgID)
		if err != nil {
			return nil, err
		}
		for _, m := range members {
			if m.Active && !seen[m.IdentityID] {
				seen[m.IdentityID] = true
				out = append(out, m.IdentityID)
			}
		}
	}
	if out == nil {
		out = []string{}
	}
	sort.Strings(out)
	return out, nil
}
