package local

import (
	"context"
	"errors"

	"golang.org/x/crypto/bcrypt"

	api "code.zhenbei.tech/unilibs/iam/api"
)

// Engine 的 EIAMService 实现（批次一：租户与成员，DESIGN-EIAM §2.8/§4.4）。
// 方法接收者仍是 *localiam.Engine——接口满足是静态的，装配与否由方法运行时行为
// 表达：未装配对应依赖返回 ErrNotImplemented（501，与 AssignRoles 未装角色
// 存储同款先例）。多标识/数据范围/tier 化登录/机器身份/Agent 段随各自批次
// 并入本文件。

// eiamDisabled 未装配租户扩展时的统一 501。
func (e *Engine) eiamDisabled() error { return api.ErrNotImplemented }

// 接口满足是静态的：装配与否由方法运行时行为表达（501/真实实现）。
var _ api.EIAMService = (*Engine)(nil)
var _ api.MemberBatchService = (*Engine)(nil)

// CreateTenant 建租户（code 全局唯一，冲突 → ErrConflict）。code 是 join key，
// 语法由宿主约定；kit 只做非空校验。
func (e *Engine) CreateTenant(ctx context.Context, req *api.TenantRequest) (*api.Tenant, error) {
	if e.tenants == nil {
		return nil, e.eiamDisabled()
	}
	if req == nil || req.Code == "" {
		return nil, api.ErrBadRequest
	}
	t := &api.Tenant{Code: req.Code, Name: req.Name, Status: api.TenantStatusEnabled}
	if err := e.tenants.Create(ctx, t); err != nil {
		return nil, err
	}
	return t, nil
}

// GetTenant 按 code 取租户（缺 → ErrNotFound）。
func (e *Engine) GetTenant(ctx context.Context, code string) (*api.Tenant, error) {
	if e.tenants == nil {
		return nil, e.eiamDisabled()
	}
	if code == "" {
		return nil, api.ErrBadRequest
	}
	return e.tenants.GetByCode(ctx, code)
}

// ListTenants 列出全部租户（量级小，不分页）。
func (e *Engine) ListTenants(ctx context.Context) ([]*api.Tenant, error) {
	if e.tenants == nil {
		return nil, e.eiamDisabled()
	}
	return e.tenants.List(ctx)
}

// SetTenantStatus 启停租户：disabled 的租户不再是登录候选（登录门与候选集
// 两处同时执法）；既有会话的下线执法在成员/身份维度的 Verify，租户维度不
// 追溯（与 jwt 无吊销差异同款文档化口径）。
func (e *Engine) SetTenantStatus(ctx context.Context, code, status string) error {
	if e.tenants == nil {
		return e.eiamDisabled()
	}
	if code == "" || (status != api.TenantStatusEnabled && status != api.TenantStatusDisabled) {
		return api.ErrBadRequest
	}
	return e.tenants.SetStatus(ctx, code, status)
}

// EnsureMember 幂等建档+挂租户（DESIGN-EIAM §4.4）：主标识命中既有身份 → 回填
// 空缺字段（display_name/email/phone/avatar 既有值为空且请求非空才更新，
// Attributes 键级只补缺失键——EnsureIdentity 同款）+ 幂等 membership；未命中 →
// 以空口令摘要建档（Login 对其恒 401，只能经信任缝/改密后进入）+ membership。
// 建档/回填后身份行 backend_tier 为空时回填 enterprise——员工账号过登录成员门
// （通道缺席时尽力而为跳过：自备身份存储未实现 IdentityTierStore 的宿主，
// 员工不会自动分层，需自行维护分层列）。跨租户同自然人 = 同 identity 多条
// membership（业务数据永不合并）。可选 Identifiers（§2.5）同批挂载：未装配
// IdentifierStore 时携带非空列表 → 501（不静默丢弃）。
func (e *Engine) EnsureMember(ctx context.Context, req *api.EnsureMemberRequest) (*api.Member, error) {
	m, _, err := e.ensureMember(ctx, req)
	return m, err
}

// EnsureMemberBatch 批量幂等建档（api.MemberBatchService 契约，2026-10
// docs-and-resolutions 批次——对齐 Kotlin SubjectRegistry.registerBatch 的
// 「逐条套用 register 语义、结果保持入参顺序」）：逐条独立执行 ensureMember，
// 每条带 created 标记；**非原子**——某条失败时此前各条已生效（错误如实上抛，
// 不回滚、不静默跳过）。未装配租户三件套 → 501（与单条面同款零值先例）。
func (e *Engine) EnsureMemberBatch(ctx context.Context, reqs []*api.EnsureMemberRequest) ([]*api.MemberBatchResult, error) {
	if e.tenants == nil || e.members == nil {
		return nil, e.eiamDisabled()
	}
	out := make([]*api.MemberBatchResult, 0, len(reqs))
	for _, req := range reqs {
		m, created, err := e.ensureMember(ctx, req)
		if err != nil {
			return nil, err
		}
		out = append(out, &api.MemberBatchResult{Member: m, Created: created})
	}
	return out, nil
}

// ensureMember 是 EnsureMember/EnsureMemberBatch 共用的实现：created 标记身份行
// 是否本次新建（两级解析 miss → Create 成功 true；命中既有身份与并发撞唯一键
// 重取转回填均 false）——对齐 Kotlin SubjectRegistry.register 的
// (subject, created) 形状（词表 §5.5 幂等建档：命中即并入 created=false）。
// 行为与拆分前逐字节等价（EnsureMember 只是不透出 created 标记）。
func (e *Engine) ensureMember(ctx context.Context, req *api.EnsureMemberRequest) (*api.Member, bool, error) {
	if e.tenants == nil || e.members == nil {
		return nil, false, e.eiamDisabled()
	}
	if req == nil || req.Identifier == "" || req.TenantCode == "" {
		return nil, false, api.ErrBadRequest
	}
	// 多标识：Identifiers 依赖 IdentifierStore（§2.5），未装配时携带 → 501
	// （不静默丢弃；装配后同批挂载，见下文 Link 循环）。
	if len(req.Identifiers) > 0 && e.identifiers == nil {
		return nil, false, api.ErrNotImplemented
	}
	for _, ident := range req.Identifiers {
		if ident.Type == "" || ident.Value == "" {
			return nil, false, api.ErrBadRequest
		}
	}
	if _, err := e.tenants.GetByCode(ctx, req.TenantCode); err != nil {
		if errors.Is(err, api.ErrNotFound) {
			return nil, false, api.NewError(400, "iam: 目标租户不存在")
		}
		return nil, false, err
	}
	if req.MemberType == "" {
		req.MemberType = api.MemberTypeStandard
	}
	rec, err := e.resolveIdentity(ctx, req.Identifier)
	created := false
	switch {
	case err == nil:
		updated, berr := e.backfillMemberIdentity(ctx, rec, req)
		if berr != nil {
			return nil, false, berr
		}
		rec = updated
	case errors.Is(err, api.ErrNotFound):
		// 两级解析皆 miss 才走到建档：稳态下标识表若持有 (任意类型, v) 第二级
		// 已先命中（键解析与登录同款），此处建档不会与他人标识冲突；反向查
		// (phone,v) 只为收窄"解析→建档"间隙被并发抢注 phone 的 TOCTOU 竞态
		//（他人抢注 → 归一 ErrConflict，放弃建档）。
		if e.identifiers != nil {
			if _, rerr := e.identifiers.Resolve(ctx, api.IdentifierTypePhone, req.Identifier); rerr == nil {
				return nil, false, api.ErrConflict
			}
		}
		rec = &api.Record{Identity: api.Identity{
			ID: api.NewUUID(), Identifier: req.Identifier,
			DisplayName: req.DisplayName, Email: req.Email, Phone: req.Phone,
			Avatar: req.Avatar, Status: api.StatusNormal, Attributes: req.Attributes,
		}}
		if cerr := e.identities.Create(ctx, rec); cerr != nil {
			if !errors.Is(cerr, api.ErrConflict) {
				return nil, false, cerr
			}
			// 并发建档撞唯一键：重取一次转回填路径。
			rec, err = e.identities.GetByIdentifier(ctx, req.Identifier)
			if err != nil {
				return nil, false, err
			}
			updated, berr := e.backfillMemberIdentity(ctx, rec, req)
			if berr != nil {
				return nil, false, berr
			}
			rec = updated
		} else {
			created = true
		}
	default:
		return nil, false, err
	}
	// 分层回填：空分层账号挂上成员关系即成为企业员工（enterprise）。
	if e.tiers != nil {
		if tier := e.backendTier(ctx, rec.ID); tier == "" {
			_ = e.tiers.SetBackendTier(ctx, rec.ID, tierEnterprise) // 尽力而为
		}
	}
	// 同批挂标识（phone 联动主标识列；同身份幂等，跨身份冲突归一 409）。
	for _, ident := range req.Identifiers {
		if lerr := e.identifiers.Link(ctx, rec.ID, ident); lerr != nil {
			return nil, false, lerr
		}
	}
	m := &api.Member{IdentityID: rec.ID, TenantCode: req.TenantCode,
		MemberType: req.MemberType, Status: api.MemberStatusActive}
	if uerr := e.members.Upsert(ctx, m); uerr != nil {
		return nil, false, uerr
	}
	got, gerr := e.members.Get(ctx, rec.ID, req.TenantCode)
	if gerr != nil {
		return nil, false, gerr
	}
	return got, created, nil
}

// backfillMemberIdentity 成员建档的空缺回填（EnsureIdentity 同款纪律）+
// 空分层回填，返回回填后的最新记录。
func (e *Engine) backfillMemberIdentity(ctx context.Context, rec *api.Record, req *api.EnsureMemberRequest) (*api.Record, error) {
	fields := map[string]any{}
	if req.DisplayName != "" && rec.DisplayName == "" {
		fields["display_name"] = req.DisplayName
	}
	if req.Email != "" && rec.Email == "" {
		fields["email"] = req.Email
	}
	if req.Phone != "" && rec.Phone == "" {
		fields["phone"] = req.Phone
	}
	if req.Avatar != "" && rec.Avatar == "" {
		fields["avatar"] = req.Avatar
	}
	if len(req.Attributes) > 0 {
		merged := map[string]any{}
		for k, v := range rec.Attributes {
			merged[k] = v
		}
		added := false
		for k, v := range req.Attributes {
			if _, exists := merged[k]; !exists {
				merged[k] = v
				added = true
			}
		}
		if added {
			fields["attributes"] = merged
		}
	}
	if len(fields) > 0 {
		if err := e.identities.Update(ctx, rec.ID, fields); err != nil {
			return nil, err
		}
		fresh, err := e.identities.Get(ctx, rec.ID)
		if err != nil {
			return nil, err
		}
		rec = fresh
	}
	return rec, nil
}

// SetMemberStatus 停用/启用成员关系（停用保留标识，setActive 语义）：disabled
// 后该身份在目标租户的既有会话于下次 Verify 被拒（403）。
func (e *Engine) SetMemberStatus(ctx context.Context, identityID, tenantCode, status string) error {
	if e.members == nil {
		return e.eiamDisabled()
	}
	if identityID == "" || tenantCode == "" ||
		(status != api.MemberStatusActive && status != api.MemberStatusDisabled) {
		return api.ErrBadRequest
	}
	return e.members.SetStatus(ctx, identityID, tenantCode, status)
}

// ListMembers 分页列出租户成员（page 1 起；size 缺省 20、上限 100；越界归一）。
func (e *Engine) ListMembers(ctx context.Context, tenantCode string, page, size int) (*api.MemberPage, error) {
	if e.members == nil {
		return nil, e.eiamDisabled()
	}
	if tenantCode == "" {
		return nil, api.ErrBadRequest
	}
	if page < 1 {
		page = 1
	}
	if size < 1 {
		size = 20
	}
	if size > 100 {
		size = 100
	}
	members, total, err := e.members.ListByTenant(ctx, tenantCode, (page-1)*size, size)
	if err != nil {
		return nil, err
	}
	pages := int64(0)
	if total > 0 {
		pages = (total + int64(size) - 1) / int64(size)
	}
	return &api.MemberPage{Members: members, Page: &api.PageMetadata{
		Total: total, Size: int64(size), Current: int64(page), Pages: pages}}, nil
}

// ListTenantOptions 返回 identifier 可达的全部活跃租户（企业切换器候选）。
// 未命中 → 空列表（不泄露存在性，与跨租户探测同响应）。
func (e *Engine) ListTenantOptions(ctx context.Context, identifier string) ([]api.TenantRef, error) {
	if e.members == nil {
		return nil, e.eiamDisabled()
	}
	if identifier == "" {
		return nil, api.ErrBadRequest
	}
	rec, err := e.resolveIdentity(ctx, identifier)
	if err != nil {
		return []api.TenantRef{}, nil
	}
	return e.members.ListActiveTenantRefs(ctx, rec.ID)
}

// SwitchTenant 会话内切换企业（DESIGN-EIAM §4.4）：校验当前 token（Verify 语义，
// 含成员关系执法）→ 校验目标在活跃成员集 → opaque 模式作废旧 token（删会话行）
// 再签发目标租户会话（权限码重新冻结）；jwt 模式仅换发（无吊销，旧 token 到
// TTL 自然死亡，文档化差异）。
func (e *Engine) SwitchTenant(ctx context.Context, token, tenantCode string) (*api.Session, error) {
	if e.tenants == nil || e.members == nil {
		return nil, e.eiamDisabled()
	}
	if token == "" || tenantCode == "" {
		return nil, api.ErrBadRequest
	}
	p, err := e.Verify(ctx, token)
	if err != nil {
		return nil, err
	}
	if p.TenantCode == tenantCode {
		return nil, api.NewError(400, "iam: 目标租户与当前会话相同")
	}
	if err := e.requireActiveMember(ctx, p.ID, tenantCode); err != nil {
		return nil, err
	}
	rec, err := e.identities.Get(ctx, p.ID)
	if err != nil {
		return nil, err
	}
	// opaque：先作废旧会话再签发；jwt：Revoke 恒 no-op（无吊销）。
	if err := e.issuer.Revoke(ctx, token); err != nil {
		return nil, err
	}
	return e.issueFrozenSession(ctx, rec, e.backendTier(ctx, rec.ID), tenantCode)
}

// ---- 批次二：数据范围（挂角色）+ tier 化登录（DESIGN-EIAM §2.2/§2.3/§4.6）----

// SetRoleScope 写角色数据范围（nil = 清除配置，回到缺省 all）。入网严格校验：
// scope 必须是五值之一（"dept" 别名规范化为 dept_only 落库）；custom 必带非空
// OrgIDs；非 custom 的 OrgIDs 落库丢弃（宽度语义只认 scope 本身）。未装配
// RoleScopeStore → 501。
func (e *Engine) SetRoleScope(ctx context.Context, roleName string, scope *api.RoleScope) error {
	if e.roleScopes == nil {
		return e.eiamDisabled()
	}
	if roleName == "" {
		return api.ErrBadRequest
	}
	if scope != nil {
		// 入网严格校验 + "dept" 别名规范化（Kotlin wire 值统一落为 dept_only，
		// 库内与读面不出现 "dept" 字面值）。
		normalized, err := api.ParseDataScope(scope.Scope)
		if err != nil {
			return api.ErrBadRequest
		}
		scope = &api.RoleScope{Scope: normalized, OrgIDs: scope.OrgIDs}
		if scope.Scope == api.DataScopeCustom && len(scope.OrgIDs) == 0 {
			return api.NewError(400, "iam: custom 数据范围必须配置 org_ids")
		}
		if scope.Scope != api.DataScopeCustom {
			scope.OrgIDs = nil
		}
	}
	return e.roleScopes.Set(ctx, roleName, scope)
}

// GetRoleScope 读角色数据范围；无配置 → ErrNotFound（= 缺省 all）。
func (e *Engine) GetRoleScope(ctx context.Context, roleName string) (*api.RoleScope, error) {
	if e.roleScopes == nil {
		return nil, e.eiamDisabled()
	}
	if roleName == "" {
		return nil, api.ErrBadRequest
	}
	return e.roleScopes.Get(ctx, roleName)
}

// LoginInTier tier 化登录（§4.6 收紧口径，防 fail-open）：端点隐含 tier 来自
// 宿主路由层（不可信客户端输入不得直传）。匹配规则：
//   - 端点 tier ∈ {platform, enterprise, workspace}：身份行 backend_tier 必须
//     相等，否则 403"账号层级与登录端点不匹配"（空 backend_tier 只允许 user/
//     不带 tier 端点——platform 层绝不向空分层账号开口）；
//   - 端点 tier 为 user/空：不校验 backend_tier（分层与未分层账号均可进），
//     会话 tier 取端点隐含值（tier 是会话属性）。
//
// tier 校验先于密码比对（不向错误层级的探测者提供密码反馈）；其余与 Login
// 同款（节流三连/状态门/多租户门按身份行 backend_tier 判定/TenantCode hint/
// 权限码与数据范围冻结）。
func (e *Engine) LoginInTier(ctx context.Context, req *api.TieredLoginRequest) (*api.Session, error) {
	if req == nil || req.Identifier == "" {
		return nil, api.ErrBadRequest
	}
	switch req.Tier {
	case "", string(api.TierUser), string(api.TierPlatform),
		string(api.TierEnterprise), string(api.TierWorkspace):
	default:
		return nil, api.NewError(400, "iam: 未知 tier "+req.Tier)
	}
	if e.lockedOut(ctx, req.Identifier) {
		return nil, api.ErrTooManyRequests
	}
	rec, err := e.resolveIdentity(ctx, req.Identifier)
	if err != nil {
		return nil, api.ErrUnauthorized
	}
	if restrictedTier(req.Tier) && e.backendTier(ctx, rec.ID) != req.Tier {
		return nil, api.NewError(403, "iam: 账号层级与登录端点不匹配")
	}
	if bcrypt.CompareHashAndPassword([]byte(rec.PasswordHash), []byte(req.Password)) != nil {
		e.recordLoginFailure(ctx, req.Identifier)
		return nil, api.ErrUnauthorized
	}
	if rec.Status != api.StatusNormal {
		return nil, api.ErrForbidden
	}
	sess, err := e.issueSessionTier(ctx, rec, req.TenantCode, req.Tier)
	if err != nil {
		return nil, err
	}
	e.clearLoginFailures(ctx, req.Identifier)
	return sess, nil
}

// restrictedTier 平台/企业/工作面三层的端点准入要求账号分层严格相等（§2.2）。
func restrictedTier(tier string) bool {
	return tier == tierEnterprise || tier == tierWorkspace || tier == string(api.TierPlatform)
}

// LinkIdentifier 给既有身份挂一条登录标识（§2.5/§4.3）：身份不存在 → 404
// （存储层语义）；占用冲突归一 409。语义细节（双向查重/phone 回填/幂等）全部
// 在 GormIdentifierStore.Link 内执法，引擎层只做装配门与身份存在性前置。
func (e *Engine) LinkIdentifier(ctx context.Context, identityID string, ident api.Identifier) error {
	if e.identifiers == nil {
		return e.eiamDisabled()
	}
	if identityID == "" || ident.Type == "" || ident.Value == "" {
		return api.ErrBadRequest
	}
	if _, err := e.identities.Get(ctx, identityID); err != nil {
		return err
	}
	return e.identifiers.Link(ctx, identityID, ident)
}

// UnlinkIdentifier 摘除一条登录标识：身份不存在 → 404；未挂载 → nil（幂等
// 删除，api.IdentifierStore.Unlink 契约）；phone 型摘除且主标识列为同值时
// 一并清空。
func (e *Engine) UnlinkIdentifier(ctx context.Context, identityID, idType, value string) error {
	if e.identifiers == nil {
		return e.eiamDisabled()
	}
	if identityID == "" || idType == "" || value == "" {
		return api.ErrBadRequest
	}
	if _, err := e.identities.Get(ctx, identityID); err != nil {
		return err
	}
	return e.identifiers.Unlink(ctx, identityID, idType, value)
}

// ListIdentifiers 平铺某身份的全部登录标识（不含主标识列；空列表 = 无扩展
// 标识）。身份不存在 → 404。
func (e *Engine) ListIdentifiers(ctx context.Context, identityID string) ([]api.Identifier, error) {
	if e.identifiers == nil {
		return nil, e.eiamDisabled()
	}
	if identityID == "" {
		return nil, api.ErrBadRequest
	}
	if _, err := e.identities.Get(ctx, identityID); err != nil {
		return nil, err
	}
	return e.identifiers.ListByIdentity(ctx, identityID)
}
