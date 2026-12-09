# code.zhenbei.tech/unilibs/iam — 可复用的身份与访问管理（IAM）工具箱

「一个契约面 + 内嵌实现 + 启动期工厂」：

```
宿主项目 ──依赖──▶ api（契约：Service/Identity/Principal/权限码/IdentityStore）
                     │
            工厂 iam.New(cfg) —— 仅 local 一档
                     │
                local（内嵌引擎）
```

- **api**：全部契约，含存储接口（`IdentityStore`/`Record`）。零外部依赖，叶子包。
- **local**：内嵌 Local IAM。bcrypt 凭证 + 不透明令牌会话（或无状态 JWT）+ 权限码
  （静态角色映射 + 角色授权表 + 宿主 Resolver 钩子）。存储可自备（api 接口）或用默认
  GORM 实现（`iam_identities` / `iam_sessions` / `iam_role_assignments`）开箱即用。
- 工厂（根包）：`iam.New` 装配 local 引擎（唯一模式）。需要对接独立部署的身份服务端
  时，由业务方在自己仓库实现 `api.Service` 并注入——kit 零 SDK 依赖（见
  「对接远端身份服务端」节）。

本模块**零业务依赖**（gorm、golang-jwt/v5、x/crypto），自带 Error/UUID/迁移 SQL/
测试，是 unilibs-go 仓的独立子 module（与 base 各自独立打 tag）。

## 接入

唯一方式是 **module 版本依赖**：

```bash
go get code.zhenbei.tech/unilibs/iam
```

vanity 域名已配置 `go-import` meta；本地联调可用 go.mod replace 指向本地
clone（见[根 README](../README.md)）。

## 只要 Local IAM？

Local IAM = **`api/` + `local/` 两个包**：只 import 这两个包即可，不经过根包
工厂、直接构造引擎：

```go
cfg, _ := localiam.Config{TokenMode: localiam.TokenModeOpaque}.Normalize()
svc, err := localiam.NewEngine(cfg,
    localiam.NewGormIdentityStore(db),                              // 或自备 api.IdentityStore
    localiam.NewOpaqueIssuer(localiam.NewGormSessionStore(db), cfg.TokenTTL),
    localiam.WithRoles(localiam.NewGormRoleStore(db)),
    localiam.WithRegistry(reg),
)
// svc 就是 api.Service：Register/Login/Verify/Logout/改密/资料/权限码
```

建表 SQL 内嵌于 `local/migrations/`（pg/mysql 双方言），包进宿主的迁移运行器即可
（示例见根 README iam 节）；测试/内存库可改用 GORM AutoMigrate。套件测试只依赖
sqlite 内存库，原样可跑。

## 契约（package api）

```go
type Service interface {
    Register(ctx, *RegisterRequest) (*Identity, error)
    Count(ctx) (int64, error)
    Login(ctx, *LoginRequest) (*Session, error)        // 权限码在登录时解析冻结
    Verify(ctx, token string) (*Principal, error)      // 令牌 → 已认证主体
    Logout(ctx, token string) error                    // 幂等；jwt 模式为 no-op
    Get / GetByIdentifier / ListByIDs / UpdateProfile
    ChangePassword / ResetPassword
    AssignRoles(ctx, identityID string, roleNames []string) error  // 整体替换角色集
    ListRoleNames(ctx, identityID string) ([]string, error)
    VerifyMFA(ctx, mfaToken, code string) (*Session, error)  // MFA 二次验证
    SelectTenant(ctx, *SelectTenantRequest) (*Session, error) // 多租户选择登录
    ExchangeSession(ctx, identifier string) (*Session, error) // 外部身份兑换会话（信任缝）
    EnsureIdentity(ctx, *EnsureIdentityRequest) (*Identity, error) // 外部身份静默建档（get-or-create 信任缝）
}

type Principal struct {           // 已认证主体：身份 + 会话 + 权限码
    Identity
    SessionID       string
    PermissionCodes []string      // 权限码集；local: 登录时解析并冻结进会话载体
}
```

错误统一为 `api.Error{Code, Msg}`（code = HTTP 状态码），哨兵：`ErrBadRequest/401/403/
404/409/429/500/501/503` 与 `ErrPermissionSourceUnavailable`（503，权限事实源
fail-closed：角色存储/宿主 Resolver 故障时登录与验签上抛，不冻结空码集——
「无法判定」不是「无权限」，见批次四节）。存储实现须把"不存在/唯一冲突"归一为
`ErrNotFound/ErrConflict`（gorm 宿主可直接用 `localiam.NormalizeStoreErr` 做方言兜底）。

**兼容性标注（2026-10）**：`Service` 接口新增 `AssignRoles/ListRoleNames/VerifyMFA/
SelectTenant`（2026-10-05），对自实现 `api.Service` 的宿主是**编译破坏**，需同步补齐四方法。
语义：local 模式 `AssignRoles/ListRoleNames` 委托角色授权存储（整体替换；未装配存储 →
501 ErrNotImplemented）；`VerifyMFA` 自 MFA 批次（2026-10）在 local 落地——装配
MFA 扩展后激活（未装配仍 501，见下节）；`SelectTenant` 在装配租户扩展后激活（见下节），
未装配仍 501。远端服务端适配的口径由适配层自定（例：角色治理权威在服务端 →
`AssignRoles/ListRoleNames` 恒 501、码集改由 claim/权限端点解析）。MFA/租户选择
两门是 `api.Service` 契约的公共形状：Login 被门拦截时返回结构化
`*PendingError{Kind, MFAToken/SelectionToken, AvailableTenants}`，宿主 errors.As
取中间凭证，替代对裸 401/409 的解析。

`EnsureIdentity`（2026-10-05）同为接口新增（自实现宿主需同步补齐，编译破坏）：
外部身份静默建档的 get-or-create 信任缝——宿主自验外部凭证后服务端内部调用，
**绝不映射公开 HTTP 端点**；命中仅回填空缺字段（display_name/avatar 既有值为空且
请求非空才更新，Attributes 键级只补缺失键），未命中以空口令摘要创建（Login 恒 401），
并发撞唯一键重取一次收敛。远端服务端适配按同口径恒 501（凭证权威在外部服务端，
不代建外部身份）。

## EIAM 扩展：租户与成员（2026-10 批次一）

CIAM/EIAM 由**装配表达**：不装租户扩展 = CIAM 内核（单租户，登录路径与扩展前
逐字节等价）；装配后，分层为 `enterprise`/`workspace` 的账号（员工）在登录时过
**多租户门**，空分层账号（消费者/平台）保持内核行为、签发空租户会话。

```go
svc, err := iam.New(cfg, iam.Deps{
    DB:                db,
    TenantStore:       localiam.NewGormTenantStore(db),       // iam_tenants
    MemberStore:       localiam.NewGormMemberStore(db),       // iam_members
    PendingTokenStore: localiam.NewGormPendingTokenStore(db), // iam_pending_tokens
})
// 三件套同给才激活；任一缺省 = 不装配（零值路径与现状逐字节等价）。
// svc.(api.EIAMService) 断言恒成功；未装配时方法返回 501。
e := svc.(api.EIAMService)
e.CreateTenant(ctx, &api.TenantRequest{Code: "acme", Name: "Acme"})
e.EnsureMember(ctx, &api.EnsureMemberRequest{Identifier: "emp-1", TenantCode: "acme"})
```

直接构造引擎时用 `localiam.WithTenants(tenantStore, memberStore, pendingTokenStore)`。
建表 SQL：`local/migrations/{pg,mysql}/0004_eiam.up.sql`（append-only，双方言；编号顺延既有 0003_login_failures；
SQLite 测试经 `AutoMigrate` 建同名列，模型 `TenantModel/MemberModel/PendingTokenModel`）。

行为要点（正反例均有测试锁定，`local/eiam_tenant_test.go`）：

- **登录门**（`Login`/`ExchangeSession`，请求 `LoginRequest.TenantCode` 是偏好
  hint）：员工账号查活跃成员关系（成员 active × 租户 enabled）——零个 → 403；
  唯一或 hint 命中 → 静默签发钉死该租户的会话；多个 → `PendingError{Code:409,
  Kind:"tenant_selection_required", SelectionToken, AvailableTenants}`（候选含
  全部活跃租户；错误/过期 hint 被忽略不拒绝）。
- **`SelectTenant`**（免密路径 SelectionToken+Identifier 或密码重登路径）：
  token 一次性、**消费即焚**（验证对错都删）；Identifier 解析结果必须与 token
  背后身份一致（防挪用）；目标租户必须在该身份活跃成员集。
- **`SwitchTenant`**（会话内切换企业）：opaque 模式作废旧 token 再签发；jwt 模式
  仅换发（无吊销，旧 token 到 TTL 自然死亡）。
- **成员执法**：会话钉死租户后，成员停用/移除 → 既有会话下次 `Verify` 403
  （本地投影的强制下线）；停用租户不再是登录/切换候选。
- **会话冻结**：`Principal.TenantCode/Tier/DataScope/PrincipalType`（空串 = 旧
  行为）与权限码一起冻结进会话载体（opaque 会话行 / jwt 自定义 claims）。
  业务 handler 的租户上下文**唯一来源**是 `Principal.TenantCode`，不得接受客户端
  传入的租户参数。
- **分层通道**：身份行的 backend_tier 经 `localiam.IdentityTierStore` 可选能力接口
  读写（默认 GORM store 已实现；自备身份存储未实现时按空分层处理）；
  `EnsureMember` 建档时空分层自动回填 enterprise（员工过门）。
- `EnsureMember`：幂等建档+挂租户（未命中以空口令摘要建档，Login 恒 401，须先
  `ResetPassword`）；重跑不覆写既有成员状态；`Identifiers` 同批挂载已随批次三
  交付（未装配 `IdentifierStore` 时携带 → 501）。
- **注册面 409 分歧（文档化分歧，非对齐目标）**：公开自注册 `Register` 标识
  冲突 → 409 `ErrConflict`（防枚举+语义直白）——与 Kotlin `SubjectRegistry.
  register` 的幂等建档（任一标识命中即并入既有主体、返回 `created=false`，
  TCK `SubjectRegistryContract.registerIsIdempotentForSameIdentifier` 锁定）
  **有意分歧**：kit 的幂等 get-or-create 收敛只存在于内部信任缝
  （`EnsureIdentity`/`EnsureMember` 及下述批量面），绝不映射公开注册端点。
- **`EnsureMemberBatch`（批量幂等建档，2026-10 docs 批次）**：扩展接口
  `api.MemberBatchService`（类型断言暴露，不进 `api.Service`；对齐 Kotlin
  `SubjectRegistry.registerBatch`「逐条套用 register 语义、结果保持入参顺序」）。
  逐条独立套用 `EnsureMember`，结果保序、每条带 `Created` 标记（两级键解析
  miss 身份行本次新建 true；命中既有身份幂等并入 false）；**非原子**——某条
  失败时此前各条已生效（错误如实上抛，不回滚、不静默跳过）；空批 → 空结果。
  未装配租户三件套 → 501；远端适配可不实现本接口（断言失败即缺席，批量编排
  由宿主在适配层完成）。管理/导入场景的服务端内部信任缝（建空口令账号），
  宿主须以管理面鉴权收口。

```go
b := svc.(api.MemberBatchService) // local 工厂产物断言恒成功
res, _ := b.EnsureMemberBatch(ctx, []*api.EnsureMemberRequest{
    {Identifier: "emp-1", TenantCode: "acme"}, // 两级解析 miss → Created=true
    {Identifier: "emp-1", TenantCode: "beta"}, // 同身份第二租户并入 → false
    {Identifier: "emp-2", TenantCode: "acme"}, // 重跑时 → false（幂等收敛）
})
```
- 租户治理四方法（`CreateTenant/GetTenant/ListTenants/SetTenantStatus`）local 实现
  `iam_tenants`；远端适配可按同口径恒 501（租户治理权威在服务端运营面）。

多租户候选集**不按 tier 过滤**：kit 的租户选择只认活跃成员集，按层级收窄候选
（防越权）由宿主管理面上层实施（强制项）。

## EIAM 扩展：组织架构、数据权限与 tier（2026-10 批次二）

**tier（管理面层级，与权限码正交）**：`api.Tier` 四值（platform/enterprise/
workspace/user）+ 两个准入原语——`Tier.MatchPath(path)` 段精确匹配（`/user` 前缀
不放行 `/users`，绝不用朴素 HasPrefix）与 `Principal.RequireTier(want)`（无会话
401 / 层级不符 403，严格相等：空 tier 会话不匹配任何层级）。"tier → 前缀集"装配
（含别名前缀）属宿主路由注册域，用 MatchPath 组合实现。tier 化登录
`EIAMService.LoginInTier`（端点隐含 tier 由宿主路由层传入）：platform/enterprise/
workspace 端点要求身份行 `backend_tier` 严格相等（空分层账号只允许 user/不带
tier 端点，**platform 绝不向空分层账号开口**）；user/空端点不校验；会话 tier 取
端点隐含值（tier 是会话属性，同一账号可从不同端点持不同 tier 会话）；tier 校验
先于密码比对。分层读写经 `localiam.IdentityTierStore`（EnsureMember 自动回填
enterprise）。

**数据范围（挂角色，登录冻结）**：`api.DataScope` 五值小写字符串
（all/dept_and_sub/dept_only/self/custom，取值集对齐 Kotlin `DataScope` 枚举；与
远端服务端 wire 层 Int level 数值的映射留待其细粒度数据权限接入）。`RoleScopeStore`
（默认 GORM 实现 `iam_role_scopes` 表）挂角色配置，`MostPermissive` 多角色聚合
取最宽（任一角色无配置 → all；custom 只与 self 共存，与显式部门范围混合时显式
优先）。登录（Login/LoginInTier/SelectTenant/SwitchTenant/ExchangeSession）对
**租户会话**冻结 `Effective(角色集)` 进 `Principal.DataScope`（空 = all），
opaque 落会话行 / jwt 落 `data_scope` claim；无租户/平台会话恒空。执行点是宿主
controller 层：非 all 时调 resolver 翻译为可见集合（kit 不做 SQL 拦截器）。

**跨栈对齐（Kotlin unilibs-iam ↔ kit）**：

| Kotlin `DataScope` | kit | 备注 |
|---|---|---|
| `all` | `all` | 同形 |
| `dept_and_sub` | `dept_and_sub` | 同形 |
| `dept` | `dept_only` | **值名差异**（kit 值集定版） |
| `self` | `self` | 同形 |
| `custom` | `custom` | Kotlin 仅钉形状（组织节点 uuid 集合），kit 已有 OrgIDs 承载与 resolver 全实现 |

- 入网互认：kit `ParseDataScope` 认 `"dept"`，**返回值规范化为 `"dept_only"`**
  （kit 内部与出网不出现 `dept` 字面值）；反向不互认——Kotlin `fromCode` 不认
  kit 的 `dept_only`，向 Kotlin 端发值须用 `dept`（两侧严格解析，跨端发错值即
  400）。
- **聚合规则差异（文档化分歧，非对齐目标）**：Kotlin `mostPermissive` 纯序数
  取最宽（custom 序数最高恒输给任何显式范围，custom+self → self，元素级 null
  跳过，集合缺失视同 ALL）；kit 是「任一角色无配置 → all」「custom 只与 self
  共存归 custom（OrgIDs 并集）、与显式部门范围混合显式优先」。kit 聚合与远端
  服务端语义一致，有意不改齐 Kotlin。
- 远端服务端 wire 层 Int level(1-5) 的映射维持文档化待定（远端适配恒 all＝
  DataScope 空，不跨界）。

**组织架构（邻接树 + 成员挂载）**：`api.OrgService`（默认 GORM 实现 `iam_orgs`/
`iam_org_members` 表）——树为单表邻接（parent_id），全量平铺载入内存执行守卫
（企业内组织量级小）：同父同名 409（不同分支可同名）、跨租户父/挂人 400、
MoveOrg 沿 parent 链上溯判环（移到自身子树 400）、DeleteOrg 仅叶子（有子或有
成员 409）。`localiam.OrgDataScopeResolver` 把冻结的 scope 翻译为可见 identity 集
（all/nil → nil 不过滤；self → 本人；dept_only → 同节点成员；dept_and_sub →
节点子树成员；custom → 指定节点含子树并集；停用挂载不参与；未挂组织的 viewer
非 all 只见本人，fail-closed）。返回 nil（不过滤）与空切片（空集）严格区分。

**角色治理面（kit 决议：不加角色 CRUD，2026-10 docs 批次定标）**：Kotlin
unilibs-iam 的运行时角色实体面（`DefaultRoleService` 的 createRole/updateRole/
角色→权限码运行时改绑 + `ENTERPRISE_ADMIN` 种子角色禁改保护 + 未知权限码
400 白名单校验）**不上移 kit**——kit 的角色模型是 `PermissionRegistry` 静态
映射（编译期 role→codes，`api/permission.go`）+ `AssignRoles` 按名分配 +
`SetRoleScope` 数据范围，再加运行时角色实体表会形成**双事实源**（静态注册表
与 DB 角色行漂移无人裁决）。需要运行时建角色/改绑码集的宿主（如企业管理员
自建角色）用既有扩展点组装：宿主自建角色表（含码集）→ `localiam.WithResolver`
注入 `PermissionResolver` 钩子（登录/验签时 `resolvePermissions` 取
「注册表静态展开 ∪ Resolver 结果」并集，`local/engine.go`）→ `AssignRoles`
按名分配。Kotlin 的权限码白名单校验与种子角色保护（种子角色码集固定全量、
禁改）归宿主管理面自实施；确需 kit 面时按扩展接口（如 `api.RoleAdminService`）
+ 类型断言另立批次，不进本期。

```go
svc, _ := iam.New(cfg, iam.Deps{
    DB: db, /* ...租户三件套... */
    RoleScopeStore: localiam.NewGormRoleScopeStore(db), // 数据范围（可选）
    Org: &localiam.OrgStores{                            // 组织域（可选，独立装配）
        Orgs: localiam.NewGormOrgStore(db), Members: localiam.NewGormOrgMemberStore(db)},
})
e, o := svc.(api.EIAMService), svc.(api.OrgService)
e.SetRoleScope(ctx, "sales", &api.RoleScope{Scope: api.DataScopeDeptAndSub})
root, _ := o.CreateOrg(ctx, &api.OrgRequest{TenantCode: "acme", Name: "总部"})
o.SetOrgMembers(ctx, root.ID, []string{identityID})
// 鉴权面：p.RequireTier(api.TierEnterprise)；查询面：resolver.VisibleIdentityIDs(...)
r := localiam.NewOrgDataScopeResolver(orgStore, orgMemberStore)
```

建表：批次一 `0004_eiam.up.sql` 已含 `iam_orgs`/`iam_org_members`/
`iam_role_scopes`（append-only，本批零新迁移；GORM 模型 OrgModel/
OrgMemberModel/RoleScopeModel 经 AutoMigrate 建同构表）。

## EIAM 扩展：多标识（2026-10 批次三）

一个身份多个登录键：手机号/邮箱/社交 openid 等与主标识（`iam_identities.identifier`
列）并存，**主标识列语义零改动**（identifier 字段保持主标识兼容）。

**两级键解析（顺序全文唯一定死）**：登录类缝
（`Login`/`LoginInTier`/`ExchangeSession`/`SelectTenant`/`ListTenantOptions`/
`EnsureMember`）先查主标识列（精确命中即用——未装配标识目录时与既有路径逐字节
相同），miss 再查 `iam_identifiers`（phone > email > 其余按注册序）。两级皆
miss 按原 401/404 口径，不泄露存在性。若数据被外部写坏（同值两键空间指向不同
身份——正常写入路径的查重会拒绝制造），主标识列胜出。

**两键空间一致性**：标识表 `(type, value)` 唯一索引与主标识列唯一索引
互不知晓，一致性由写入侧双向查重 + phone 单向联动保证：

- `Link(phone, v)`：标识表 (phone,v) 或他人主标识列被 v 占用 → 409；主标识列
  为空时回填 v（非空且 ≠ v 只写标识表不冲突）；同身份幂等。其余类型不动主标识列。
- `Unlink(phone, v)`：仅当主标识列 == v 时一并清空（手机号换绑释放旧值）；
  不存在幂等 nil。
- `Register`/`EnsureMember` 携带 `Identifiers`：逐条预检（占用 → 409）+ 建档后
  同批挂载；`EnsureMember` 建档前反向查 (phone, v) 收窄并发抢注竞态。稳态下
  "主标识列 miss、标识表 hit"不会重复建档——管理面键解析与登录同款两级语义。

```go
svc, _ := iam.New(cfg, iam.Deps{DB: db,
    IdentifierStore: localiam.NewGormIdentifierStore(db)}) // localiam.WithIdentifiers
svc.Register(ctx, &api.RegisterRequest{Identifier: "alice", Password: "pass123",
    Identifiers: []api.Identifier{{Type: api.IdentifierTypePhone, Value: "13800138000"}}})
e := svc.(api.EIAMService)
e.LinkIdentifier(ctx, identityID, api.Identifier{Type: "wechat_openid:wx1", Value: "oX-123"})
e.ListIdentifiers(ctx, identityID)
svc.Login(ctx, &api.LoginRequest{Identifier: "oX-123", Password: "pass123"}) // 第二级键
```

标识类型是开放集（小写字符串，`phone`/`email`/`username` 为内置常量）；openid
类存在 appid 二义性的用复合类型名编码 scope（如 `wechat_openid:wx123`），保持
(type, value) 全局唯一。**merge/retire（同自然人多身份合并/退役）不做**：多企业
身份按 identity + 多条 membership 建模，业务数据永不跨身份合并（设计裁剪）。
未装配 `IdentifierStore`（Deps 零值）时多标识方法面
（Link/Unlink/List/携带标识的 Register/EnsureMember）→ 501，不静默丢弃。

建表：批次一 `0004_eiam.up.sql` 已含 `iam_identifiers`（append-only，本批零新
迁移；GORM 模型 IdentifierModel 经 AutoMigrate 建同构表）。远端适配如需本地
标识影子目录，由适配层自持存储与写入。

## EIAM 扩展：机器身份与 AI Agent（2026-10 批次四）

**service-account（机器主体）**：`RegisterMachine` 建 client_id+client_secret
凭证（secret 服务端只存 bcrypt 摘要，明文仅创建/`RotateMachineSecret` 时返回
一次；ClientID 空 = 服务端生成 `agent-` 前缀）。`LoginMachine` 是
client_credentials 语义：凭证任一错误 → 401（不泄露存在性）；status 非
active → 403；签发 `Principal.PrincipalType=machine` 的会话（Tier 缺省取
machine 行，可由请求覆盖；无租户上下文，DataScope 空 = all）。
**主体类型三值（对齐 Kotlin `PrincipalType`）**：`PrincipalType` 为
user（缺省，空串同义）/ machine / agent——挂有登记行且全部 registered 的
service-account，`LoginMachine` 签发 `PrincipalType=agent`（机器身份的带登记
变体，仍落 machine 语义：Verify 分流、状态执法、Tier/DataScope 口径与
machine 同款），消费方按 ptype=agent 做 agent 专属策略/审计。命名差异备忘：
Kotlin 侧 code 为 human/machine/agent（Go 的 user ↔ Kotlin human）。

**权限事实源 fail-closed（对齐 Kotlin `PermissionSourceUnavailable`）**：登录
（Login/LoginInTier/SelectTenant/SwitchTenant/ExchangeSession/LoginMachine）与
Verify（jwt 现解析）遇角色存储或宿主 Resolver 故障时上抛
`ErrPermissionSourceUnavailable`（503）——「无法判定」不是「无权限」，禁止
返回空集冒充合法判定后冻结进会话（否则 DB 抖动会造成用户全 403 至重登的
难定位事故）。无角色主体的**合法空集**语义不变（正常签发空码集会话）。

**机器会话的 Verify 分流**：机器令牌 subject = client_id（外部自然键），
Verify 不查 iam_identities、不做成员关系执法，改查 machine 行填充
Principal（Identifier/DisplayName/Attributes），status 非 active 即时断流
（suspended/retired → 403）。分流判定覆盖 **machine 与 agent 两类 ptype**
（agent 会话同走机器路径，签发侧升级与分流侧判值成对扩）。`SetMachineStatus`
retired（终态）同批作废该机器全部 opaque 会话（Verify → 401）；jwt 模式无
吊销，靠状态断流（文档化差异）。机器权限码走宿主既有装配
（registry/角色/resolver），键即 client_id。

**Agent（智能体身份码 AIC 登记）**：`RegisterAgent` 登记 GB/T 44AC OID 串
（≤64、点分数字弧段格式校验；entity 必带非空 ontology_aic，本体行禁带）。
**段级结构校验（L1~L8 一致、L9=0/≠0、issuer 取 L6 段缺省）不在 kit 二次
实现**——权威在 agent 身份登记服务端。五态状态机：pending → registered|rejected；
registered → suspended；pending|suspended → registered（Resume，首次补
RegisteredAt）；任意非终态 → revoked（终态不可逆，同名 aic 唯一索引拦复活）。

**登录门 fail-closed**：机器挂有任一 aic_status != registered 的
登记行，`LoginMachine` 即 403——无登记行的普通 service-account 放行；
登记行全部 registered 时签发侧升级 `PrincipalType=agent`（见上文主体类型三值）。

**Agent 归属 owner 的跨栈分歧（文档化，kit 侧无 owner 概念）**：Kotlin
`MachineIdentityRegistry.registerAgent(TenantRef, SubjectRef owner, AgentDraft)`
把 Agent 建模为**归属 owner 主体**（自助面 owner=当前会话、非本人 404）+
active/suspended/retired 三态；kit 采用 AIC 登记轨（五态状态机，
无归属主体）——「谁能管理这个 Agent」的判权锚点缺位是**有意取舍**：现有
消费方尚无 Agent 自助管理面需求，管理面判权由宿主在 service-account 管理通道
之上自行实施。若后续需要自助面，占 0005 迁移给 `iam_agent_identities` 加
`owner_identity_id`（nullable）+ 登记请求带 owner + 读面回显 + 非本人 404；
五态状态机保留（registered 缺省已等价 Kotlin active，比三态宽是对齐登记服务端语义的取舍）。

```go
svc, _ := iam.New(cfg, iam.Deps{DB: db,
    MachineStore: localiam.NewGormMachineStore(db),       // 成对装配才激活
    AgentIdentityStore: localiam.NewGormAgentStore(db)})
e := svc.(api.EIAMService)
creds, _ := e.RegisterMachine(ctx, &api.MachineRequest{DisplayName: "数据同步机器人"})
sess, _ := e.LoginMachine(ctx, &api.MachineLoginRequest{
    ClientID: creds.Machine.ClientID, ClientSecret: creds.ClientSecret})
// sess.Principal.PrincipalType == "machine"；鉴权方按此一票分流
// （挂 registered 登记行的机器登录升级为 "agent"，仍落机器语义）
e.RegisterAgent(ctx, &api.AgentRequest{MachineID: creds.Machine.ID,
    AIC: "1.2.156.44.1.7.1", AICType: api.AICTypeOntology}) // 登记行默认 registered
```

**远端适配语义要点**（业务方自建适配的参照；与宿主身份服务端的具体端点映射由
适配层定义，kit 不锁定端点形状）：

- `LoginMachine` 在远端适配下按 client_credentials 语义以请求凭据即时换发
  令牌；机器令牌 claims 按 `principal_type=machine|agent` 一票判别映射
  `Principal.PrincipalType`（claim 缺失的回退口径由适配自定），
  `Principal.ID=Identifier=client_id`（sub）、`SessionID=jti`；租户归属校验
  以租户 code 为准——**服务端内部 id 禁当租户键**。
- `RegisterMachine`/`RotateMachineSecret`/`SetMachineStatus` 推送服务端应用面：
  服务端按应用 id 寻址（非 client_id），适配可复用 local 的 `iam_machines` 表作
  机器影子目录——推送后回填服务端应用 id，Rotate/Status 先取影子缓存，缺失按
  client_id 反查；影子写入通道由适配自持（未注入 → 501）。
- `RegisterAgent`/`GetAgentByAIC`/`Suspend|Resume|RevokeAgent` 对接服务端的
  agent 身份登记面（kit 收 AIC → 解析服务端行 id → 打状态动词）；
  服务端 application_id ↔ kit MachineID。
- 机器 token 在远端适配下不走影子目录/成员校验（停用执法在服务端签发侧 +
  jti 拉黑），与 local 的 Verify 状态断流语义对偶。
- 服务端侧 Agent 生命周期整体轨（模板实例化/owner/delegation）不在
  kit 契约（roadmap）。

建表：批次一 `0004_eiam.up.sql` 已含 `iam_machines`/`iam_agent_identities`
（append-only，本批零新迁移；GORM 模型经 AutoMigrate 建同构表）。

## 对接远端身份服务端（自建 Service 适配）

kit 零外部身份 SDK 依赖，`iam.New` 工厂仅 local 一档（传入其他模式报 500
「未知模式（支持 local）」；宿主 yaml 的未知键不报错、被静默忽略）。需要对接
独立部署的身份服务端时，由业务方在自己仓库实现 `iam/api` 的 `api.Service`
（扩展面 `api.EIAMService`/`api.OrgService`/`api.MFAService` 等按需实现，缺席
方法返回 `api.ErrNotImplemented`＝501，不静默降级），产物交宿主 rest 层装配；
远端对接配置（服务端地址/租户/凭据/JWKS/缓存 TTL 等）由宿主适配层自持，kit
不感知。

适配的通用行为口径（上文各专节已按此表述）：

- 治理与信任缝的权威在服务端 → 适配可恒 501：角色治理/租户治理/数据范围治理、
  审计与 PII 留痕、MFA 自管理面（setup/enable/disable）、`EnsureIdentity`/
  `EnsureMemberBatch` 内部信任缝；
- MFA 二次验证与租户选择两门：Login 被门拦截时返回结构化 `*PendingError`，
  适配经服务端对应端点续签（中间凭证一次性，消费即焚）；
- 影子目录（本地投影）按需自建：failure never blocks login、权限缓存
  fail-closed；与 local 引擎混布同一库时 PhoneCrypto 必须同钥（见
  「手机号静态加密」节混布纪律）。

**验收**：`iam/contract` 契约套件零改动留在 kit——业务方可驱动它验自实现
（套件只依赖 api + 标准库，环境门控模式见「跨引擎契约套件（TCK）」节）。

与宿主身份服务端的具体端点映射由宿主适配层定义，kit 不提供端点对照表。

## 审计与 PII 揭示（2026-10 审计批次）

「谁在何时对何资源做了何事」的通用留痕（`api.AuditSink`，语义对齐 Kotlin
unilibs-iam 的 audit 包）+ PII 全号揭示（校权 + 留痕 + 回传
原值，对齐 `PiiRevealCapability`/`DefaultPhoneRevealCapability`，等保合规要求）。
两能力面均为可选装配（Deps/Option 零值 = 不装配 → 501），既有登录/验签路径
零改动。

**审计出口（`api.AuditSink` / `api.AuditService`）**：`AuditEvent` 六字段
（principal_ref / tenant / action / target_ref / occurred_at / detail）。
契约条款：合法事件必须落库（append-only，不得静默丢弃）、不得改写事件字段
（尤其 `occurred_at`——事件自带时刻，非入库时钟；实现的富化也不得反写调用方
对象）、持久层异常如实上抛（审计丢行比业务报错更危险）。宿主经
`svc.(api.AuditService).RecordAudit(ctx, event)` 落事件（未装配 → 501），
或直接自用 `localiam.NewGormAuditSink(db)`——存储契约面 `api.AuditSink` 不经
Service 亦可装配。

**PII 全号揭示（`api.PiiRevealService`）**：`RevealPii(ctx, viewer, event,
plaintext)`——明文经调用方持有，能力只做校权 + 留痕 + 回传原值，不查询业务
数据。两语义严格分开（不伪装成掩码——伪装会让调用方误判成功）：

- **未装配留痕存储**（`Deps.PiiRevealLogStore` 零值）→ 501：调用方以
  `errors.Is(err, api.ErrNotImplemented)` 判缺席后**自行降级掩码展示**
  （静默降级是调用方义务，能力侧不代做）；
- **能力在位但无权**（viewer 缺席或码集不含 `api.PermissionCodePiiPhoneReveal`
  = `pii:phone-reveal`，字面值对齐 Kotlin `LocalPermissionCodes.PHONE_REVEAL`）
  → 403，且**拒绝访问不写留痕**（不产生「看了」事实）。

留痕（`iam_pii_reveal_logs`，append-only，**不记被查看的原文值**）：谁
（identity）/ 何时 / 看了谁的什么（subject_type + subject_uuid + field）/
经哪个端点（http_method + path——event 可选传入，缺省 `unknown`：Go 无隐式
请求上下文，Kotlin 的 RequestContextHolder 自动补全改为显式传参）。租户归属
`event.Tenant` 显式优先（平台超管跨租户查看必须显式传入，否则按租户检索留痕
会漏行），缺省回落查看人会话的 TenantCode。**留痕写失败不阻断业务**（判权
已通过的业务不被审计基础设施故障卡死），全号照常返回。宿主须把
`pii:phone-reveal` 注册进角色（`RegisterRole`）才有人能过判权；super_admin
的码展开发生在登录冻结时，能力面不重复判。

```go
svc, _ := iam.New(cfg, iam.Deps{
    DB:                db,
    AuditSink:         localiam.NewGormAuditSink(db),        // 可选；零值 = 501
    PiiRevealLogStore: localiam.NewGormPiiRevealLogStore(db), // 可选；零值 = 501
})
a := svc.(api.AuditService)
_ = a.RecordAudit(ctx, &api.AuditEvent{PrincipalRef: identityID,
    Action: "staff.export", TargetRef: "org-1", OccurredAt: time.Now()})
p := svc.(api.PiiRevealService)
phone, err := p.RevealPii(ctx, viewerPrincipal, // 宿主中间件 Verify 的产物
    &api.PiiRevealEvent{SubjectType: "STAFF", SubjectUUID: id,
        Field: "phone_number", HTTPMethod: "GET", Path: "/api/staff/" + id},
    plaintext) // 无权 → 403；未装配 → 501；成功 → 原样回传 + 留痕一行
```

建表：`local/migrations/{pg,mysql}/0005_audit_pii.up.sql`（append-only，
双方言，编号顺延 0004_eiam；SQLite 测试经 AutoMigrate 建同构表，模型
`AuditLogModel`/`PiiRevealLogModel`）。表形对齐 Kotlin 的
iam_audit_logs/iam_pii_reveal_logs，方言适配两处：主键数据库自增 bigint
（写入到达序 = 回放序，对齐 Kotlin 的 bigint 雪花主键）+ uuid 寻址键（本波
无读面，预留）；租户锚是 code（Kotlin 宿主的本地 enterprise_id 列不进 kit），
审计表 tenant 投影 uuid/code 双列。读面 `ListAll` 全量回放（写入序，不分页；
量级由宿主轮转/归档管理）。远端适配的两方法面可恒 501（审计与 PII 留痕
权威在服务端侧；宿主需要本地留痕可直接自用 local 的 GORM 落库面——
`localiam.NewGormAuditSink`/`NewGormPiiRevealLogStore`）。

## 手机号静态加密（2026-10 凭证批次）

等保合规要求「登录键列加密 + 盲索引」（语义对齐 Kotlin unilibs-iam 的
AesGcmCredentialCipher/HmacSha256BlindIndexCipher/IamPhoneCryptoBackfillRunner，
2026-10 上移 Go）：`iam_identities.phone` 与 `iam_identifiers(type=phone).value`
两列静态加密，phone 等值查询改走盲索引列。**装配表达，渐进启用**——不装配
= 明文落库（现行为，见下文合规边界）。

**密文格式（冻结契约）**：`v1:Base64(IV[12]||GCM-ct||tag[16])`——v1 =
AES-256-GCM 主密钥直用（32 字节，刻意不做 DEK 信封），每次随机 IV（同明文
两次加密产物不同，密文**不可**等值比较）；无 `v<数字>:` 前缀 = 存量明文，
读侧原样透传（渐进迁移兼容）；`v2:` 起步留给算法演进（当前不识别 → 报错）。
**盲索引**：HMAC-SHA256 小写 hex（64 字符），确定性输出补上等值查询面；
**pepper 独立于加密主密钥**（泄露面不同：可逆解密 vs 字典穷举，分离使轮换
互不牵连）——换 pepper = 全部 `*_idx` 列作废，须重算重填。密钥经
`localiam.NewPhoneCrypto(masterKey, pepper []byte)` 构造（各 32 字节；构造不
校验、首次用钥 fail-fast，报错含 `openssl rand -base64 32` 生成指引），经
环境变量或安全配置注入，**禁止写入任何配置文件入库**。

```go
pc := localiam.NewPhoneCrypto(masterKey, pepper) // 32+32 字节，独立两把
// ① 存量回填：宿主 main 在启动 HTTP 服务前「最早」调用（幂等 RunOnce）——
//    登录键不能懒迁移（明文行无 idx = hash 查不到 = 该用户登录 401），
//    时序对齐 Kotlin SmartLifecycle 最早相位：回填先于本进程一切运行期
//    phone 读写，瞬态 miss 不暴露给 HTTP 流量。迁移 0006 须先行应用。
res, err := localiam.RunPhoneCryptoBackfill(ctx, db, pc) // 错误如实返回（宿主记日志后继续启动 = 下次重试）
// ② 装配（与回填同一把钥匙）：
svc, _ := iam.New(cfg, iam.Deps{DB: db, IdentifierStore: localiam.NewGormIdentifierStore(db),
    PhoneCrypto: pc})            // 或引擎级 localiam.WithPhoneCrypto(pc)
svc.Register(ctx, &api.RegisterRequest{Identifier: "alice", Password: "pass123",
    Identifiers: []api.Identifier{{Type: api.IdentifierTypePhone, Value: "13800138000"}}})
svc.Login(ctx, &api.LoginRequest{Identifier: "13800138000", Password: "pass123"}) // 等值走盲索引
```

**读写面（装配后）**：写入侧 phone 列与 `*_idx` 盲索引**同语句落库**
（GormIdentityStore/GormIdentifierStore，`UpdateProfile` 换号同步更新 idx、
清空号 idx 置 NULL）；读侧（Get/List/`ListIdentifiers`）解密回明文，对外
契约零变化。**等值查询一律走 idx 列，值列对 phone 行禁 eq**：两级键解析的
第二级（phone 腿）、`Link` 双向查重、`Unlink` 定位、Register/EnsureMember
的预检全部改走 `value_idx`；非 phone 类型（email/自定义 openid 等）维持
`(type, value)` 明文等值，零改动（对齐 Kotlin 仅 PHONE 行显式加解密）。

**唯一性执法（迁移 0006）**：`iam_identifiers` 增设 `(type, value_idx)`
唯一索引——可空列承载部分唯一语义（非 phone 行与未回填行 idx 恒 NULL，
NULL 互不冲突；等价于 Kotlin 的 `WHERE type='PHONE' AND value_idx IS NOT
NULL` 部分索引，且 pg/mysql 同构——mysql 无部分索引）；既有 `(type, value)`
唯一索引**保留**：非 phone 行执法不变，phone 行密文随机 IV 不冲突，加密
迁移窗口内的明文重号行仍被其拦截（比 Kotlin 的窗口更收窄）。**方言差异
（文档化）**：`iam_identities.phone` 在 kit 从无唯一索引（Go 侧 phone 是
档案投影非登录键，Kotlin 的 `(enterprise_id, phone_number)` 唯一约束无对应
物，重号本就合法），故 0006 对该表只加列（`phone` 拓宽 VARCHAR(128) 容纳
83 字符密文 + `phone_idx`）不建唯一索引，回填不存在撞索引分支。pg/mysql
双方言迁移已在 docker 临时库实跑 fresh+upgrade 四路径验证。

**回填失败语义（对齐 Kotlin，Go 无容器生命周期改为返回错误）**：批选失败
（如 0006 未应用、列缺失）整轮结束返回错误；行失败按表分口径——
iam_identities 行失败汇总样例 id（**不含任何手机号原文**）后结束本轮，
不自动删账号行（人工核对处置）；`iam_identifiers` 的 phone 行撞
`(type, value_idx)` 时**自愈**：删除 `created_at` 较晚的败者行（保留先到者；
Kotlin 以单调 bigint id 取最小承载「先到先得」，Go 主键为随机 UUID 无时序，
改以 created_at 承载），计数入 `PhoneCryptoBackfillResult`。幂等：只扫
`*_idx IS NULL` 行、回写带 `AND *_idx IS NULL` 条件兜跨进程并发（影响行数
0 = 他副本已处理），重跑零二次伤害；版本化缺 idx 的异常行按解密值补算 idx
不重加密；空号行排除出本轮。

**合规边界（不装配 = 明文，宿主自担）**：

- `Deps.PhoneCrypto` 零值 = phone 与 phone 型标识值明文落库（既有行为，
  与未引入本批次前逐字节等价）。已应用 0006 但不装配时，phone 行的 DB 层
  唯一性由既有 `(type, value)` 索引继续承担，应用层查重仍是真实防线。
- **主标识列 `iam_identities.identifier` 明文边界**：identifier 格式宿主
  自定义（用户名/邮箱/手机号皆可），kit 对其一视同仁按明文等值查询与唯一
  索引执法——**宿主以手机号作主标识时该列明文落库**，如需静态加密须自行
  在宿主层收口（kit 的加密面覆盖档案 phone 列与标识表 phone 行，两级解析
  的第一级/主标识列不在内）。
- **混布纪律**：local 引擎与其他写入方（如远端适配的影子目录）对同一库时，
  PhoneCrypto 必须用同一把钥匙——否则明文写入的行 miss 盲索引等值查询。
- 自备存储（自实现 `api.IdentityStore`/`api.IdentifierStore`）实现
  `localiam.PhoneCryptoStore`（单方法 `SetPhoneCrypto`）即获得同一装配；
  未实现则 `WithPhoneCrypto` 对其无效果，明文/密文口径由该存储自行负责。

建表：`local/migrations/{pg,mysql}/0006_phone_crypto.up.sql`（append-only，
双方言，编号顺延 0005_audit_pii；SQLite 测试经 AutoMigrate 建同构表）。
GORM 模型 `IdentityModel.PhoneIdx`/`IdentifierModel.ValueIdx`（`*string`，
NULL = 未回填/未装配）。

**口令策略推荐值（零代码改动，配置层对齐 Kotlin IamCredentialService）**：
Kotlin 侧口令长度 8-64 位、bcrypt cost 固定 12（等保合规要求）；kit 侧
`localiam.Config` 可配但缺省偏宽（`password_min_len` 6 / `bcrypt_cost` 10），
**不改配置直接上线即带弱默认**。对齐推荐：`password_min_len ≥ 8`、
`bcrypt_cost ≥ 12`（越界已报错，见「配置参考」）；64 位上限 kit 不内置
（Kotlin 收敛在 IamCredentialService 单形态口令面，kit 的口令校验仅最小
长度），宿主入参校验层补一行即可。

## local TOTP MFA（2026-10 MFA/会话批次）

local 模式的 TOTP 二次验证全链路（语义逐字对齐 Kotlin `IamTotpService` +
`LocalAuthnService` 的 verifyMfa/setupMfa/enableMfa/disableMfa/mfaStatus 与
`IamLoginMfaStore`）：RFC 6238 标准参数集（SHA1 / 6 位 / 30s 步长——认证器
App 通用参数），±1 步（±30s）时钟容差，`crypto/subtle` 恒时比对，20 随机
字节 → Base32 无填充（32 字符）。纯标准库实现（`localiam.TotpService`），零
第三方依赖。

**装配表达**（`Deps.TotpStore` + `Deps.PendingTokenStore` 成对非 nil，或引擎级
`localiam.WithMFA(totpStore, pendingTokenStore)`）：缺任一 = 不装配（MFA 面 501、
登录无门，零值路径与现状逐字节等价）。密钥落 `iam_identities` 的
`totp_secret`（Base32 明文）/`totp_enabled` 两列（迁移
`local/migrations/{pg,mysql}/0007_mfa_totp.up.sql`，对齐 Kotlin 同名两列；
挑战态**复用** `iam_pending_tokens`，kind=`mfa`，零新表）。

```go
svc, _ := iam.New(cfg, iam.Deps{DB: db,
    TotpStore:         localiam.NewGormIdentityStore(db), // 默认身份 store 已实现 localiam.TotpStore
    PendingTokenStore: localiam.NewGormPendingTokenStore(db)})
// 登录门：totp_enabled 账号 Login 返回 *PendingError{Code:401, Kind:"mfa_required",
// MFAToken}（一次性，5 分钟，验证对错都消费）；宿主 errors.As 取 MFAToken。
sess, _ := svc.VerifyMFA(ctx, pending.MFAToken, code)
// 自管理面（扩展接口 + 类型断言，不进 api.Service）：
m := svc.(api.MFAService)
enroll, _ := m.SetupMFA(ctx, identityID)  // 密钥暂存未启用；返回 Secret + OtpauthURI（扫码导入）
m.EnableMFA(ctx, identityID, code)        // 动态码确认后才生效（防半启用锁死）
m.DisableMFA(ctx, identityID, code)       // 停用连密钥一起清
st, _ := m.MFAStatus(ctx, identityID)     // 账号安全设置页展示面
```

行为要点（正反例均有测试锁定，`local/mfa_test.go` + TCK MFA 执行位）：

- **门收口在登录类缝的签发尾**（对齐 Kotlin「共同会话签发尾部——无论凭据来自
  密码、选择态还是企微扫码」）：`Login`/`LoginInTier`/`ExchangeSession`/
  `SelectTenant`（免密与密码重登两路径）全覆盖——**选择态不得绕过 MFA**；
  `SwitchTenant`（已认证会话内的租户切换，非登录缝）与 `LoginMachine`（机器
  主体无 TOTP）不经门。
- **挑战载荷冻结签发参数**（对齐 Kotlin「挑战在权限解析之后，验证成功直接
  落库预备好的 ctx，不再二次解析」）：payload 携带权限码/tier/tenant_code/
  data_scope，`VerifyMFA` 验码通过后按冻结参数换发；空码集以 `[]` 落载荷
  （非 nil，防误触 jwt 式现解析分支）。
- **挑战 token 一次性**：消费即焚（验证对错都删，防重放枚举），TTL 5 分钟
  （对齐 Kotlin `IamLoginMfaStore`）；验码以账号行**当前** `totp_secret` 为准
  ——挑战期账号被停用/停 MFA 的竞态以 DB 为准（401）。
- **错误口径对齐 Kotlin verifyMfa（全 401）**：入参缺失 / token 过期或已消费 /
  账号不可用 / 动态码错误；自管理面 setup/enable/disable 的入参错误为 400
  （对齐 Kotlin badRequest：已启用再 setup「如需更换请先停用」、未 setup 直接
  enable「请先生成密钥」、错码「动态码错误」）。
- **自备存储**：身份存储实现 `localiam.TotpStore`（GetTotp/GetTotpEnabled/
  UpdateTotp 三方法）即获得同一装配；`Deps.TotpStore` 传该实现即可（默认
  `GormIdentityStore` 已内置）。
- **远端适配**：可不实现 `api.MFAService`（`svc.(api.MFAService)` 断言失败
  即缺席——MFA 自管理权威在服务端侧，不代理服务端的 MFA enroll 端点）；
  二次验证经 `VerifyMFA` 契约对接服务端（mfa_token 一次性，验证对错都消费）。

## 账号级会话管理面（2026-10 MFA/会话批次）

「查看本账号全部会话 + 踢出其他设备」（语义对齐 Kotlin `IamSessionStore` 的
listByAccount/revokeOthers；账号安全设置页原语）。扩展接口
`api.SessionAdminService`（类型断言暴露，不进 `api.Service`）：

```go
admin := svc.(api.SessionAdminService)
rows, _ := admin.ListSessionsByIdentity(ctx, identityID, currentToken)
// rows[i] = {SessionID: "a11bb1ec…"(脱敏前 8 字符), Current: bool, CreatedAt, ExpiresAt}
n, _ := admin.RevokeOtherSessions(ctx, identityID, currentToken) // 踢出其他设备，返回实际吊销数
```

- opaque 会话表是唯一真源：`ListSessionsByIdentity` 只返回活跃会话（过期行
  惰性清理），`SessionID` **脱敏**（前 8 字符 + `…`）只作标识不回传完整凭据；
  `currentSessionID`（调用方持有的当前令牌）命中的行标记 `Current`。
- `RevokeOtherSessions` 吊销除当前会话外全部活跃会话，计数以列表时点判定；
  身份间严格隔离。
- **jwt 令牌模式恒 501**（无会话真源，与无吊销能力的文档化差异一致）；opaque
  模式自备 `SessionStore` 未实现 `localiam.SessionLister`（按身份列表原语，默认
  GORM store 已实现）同样 501，不静默返回空列表。
- 会话行的 ip/UA 设备元数据**不做**（Go 会话表无这些列、无隐式请求上下文，
  Kotlin 的 RequestContextHolder 自动采集改为宿主 HTTP 层职责，见「本期不做」）。

## 双令牌模式一致性取舍（2026-10 决议：opaque 为推荐档）

`localiam.token_mode` 两档的一致性后果，消费方上线前必读（Kotlin 权威：local 恒
不透明会话——UUID + 会话行，`CredentialIssuer.revoke` 幂等吊销 + 会话整体
失效语义由 TCK `CredentialIssuerContract.revokeIsIdempotentAndKillsSession`
锁定，无 JWT 签发路径）：

- **opaque（缺省即推荐档）**：会话表是唯一真源——Logout/Revoke 幂等吊销、
  `SwitchTenant` 作废旧 token、停用即时断流、账号级会话管理面可用。选它即获得
  与 Kotlin local 同款强一致（对齐消费方直接用缺省即可，无需显式配置）。
- **jwt（无状态 HS256）**：换取的是无会话表的零读放大，接受以下后果——
  1. **登出无效**：`Logout` 恒 no-op（`JWTIssuer.Revoke` 无吊销能力），token
     存活到 exp（`token_ttl` 默认 168h=7 天）；
  2. **换租户旧 token 存活**：`SwitchTenant` 仅换发，旧 token 带旧租户上下文
     （`tier`/`tenant_code`/`data_scope` 冻结 claims）存活到 TTL；旧 token 在
     旧租户的成员关系被移除/停用时经 Verify 403，成员关系仍在则旧上下文一直
     可用（`TestSwitchTenantJWTNoRevocation` 锁定）；
  3. **会话管理面恒 501**：`api.SessionAdminService` 两方法（列表/踢出其他
     设备）无会话真源可用（上文「账号级会话管理面」节的 jwt 终态）。
- **两模式一致（不是差异，2026-10 docs 批次修正的失实表述）**：身份/成员/
  机器停用的断流**不经令牌模式**——Verify 状态面执法（身份行状态、成员关系
  active、machine 行 status）两模式一致**即时**拒签，jwt 旧 token 下次
  Verify 即 403，不存在「停用到 exp 才失效」（已同步修正；
  `TestVerifyMembershipEnforcement`/`...JWTMode` 两模式分别锁定）。jwt 到 exp
  才失效的是**登出与换租户旧 token 的旧租户上下文**，不是停用断流。
- 另一处方向相反的小差异：**权限码**——opaque 冻结进会话行（`AssignRoles`
  后需重登生效）；jwt 不带码集 claim，验签时现解析（下次 Verify 即生效）。
- **jwt 吊销不补**（jti 黑名单表）：确需「jwt + 可吊销」的宿主改用 opaque；
  后续若确有不可替代诉求，另立迁移编号（append-only 顺延）做可选扩展接口，
  不进本期。

## 渠道免密登录与远端 SSO：组装范式（2026-10 决议：kit 不上移）

Kotlin unilibs-iam 的两条成品认证流——企微扫码首绑（`LocalAuthnService` +
`IamWecomBindStore` 一次性 bindToken + `WecomQrcodeLoginPort` 渠道触点反转
端口）与远端 SSO 引导链（Kotlin 侧成品流：OIDC authorize/callback +
PKCE + 一次性 exchange code，token 不落 URL）——**不上移 kit**：渠道凭证交换
（企微 code 换 userid、SSO code 换 token）是宿主与渠道的私务，渠道名也不进
kit 契约（对齐 Kotlin「渠道名不进 L0、连接器由 L1 注册」的裁剪）。kit 提供
信任缝原语，宿主按下列范式组装：

**渠道免密登录（企微/微信扫码、OAuth 等）**——宿主自验渠道凭证（如微信
jscode2session 换 openid、企微 code 换 userid，失败 4xx 直接触达终端）后，
服务端内部组装（`api.Service` 注释已示范同款场景）：

1. `ExchangeSession(identifier)`：内部即登录键**两级解析**（主标识列第一级、
   `iam_identifiers` 第二级），命中直接签发（语义同 Login：权限码解析冻结、
   被禁用 403、员工身份过多租户门——多成员关系返回
   `PendingError{tenant_selection_required}`，宿主凭 SelectionToken 走
   `SelectTenant` 免密路径续签）；
2. 未命中（`ErrNotFound`，首登）：`EnsureIdentity` 静默建档（get-or-create、
   空口令摘要，Login 恒 401）+ `LinkIdentifier` 挂渠道型标识——类型用复合名
   编码 scope（如 `wecom_userid:{corpid}`、`wechat_openid:{appid}`），保持
   `(type, value)` 全局唯一；
3. 已建档/挂载后回到第 1 步 `ExchangeSession` 换会话。

**扫码首绑的「一次性 bindToken + 密码确认」**：扫码 userid 尚未关联任何员工
时，Kotlin 下发一次性 bindToken（`IamWecomBindStore`：TTL 10 分钟、验证无论
对错即删），账号密码确认后绑定。kit 不带此流——宿主自持一次性 token，存储
可复用 kit 的 `api.PendingTokenStore`（`localiam.NewGormPendingTokenStore`，
`iam_pending_tokens` 已是 MFA/租户选择共用的挑战态表；自定义 kind + payload
冻结 `{渠道, userid}`，`Consume` 即消费即焚语义）或宿主自建缓存；确认成功后
`EnsureMember`（员工场景）/`LinkIdentifier` 落绑定，再 `ExchangeSession`
签发。

**远端 SSO 引导链（宿主 console 侧 OIDC 三步，正式指引）**：SSO 由业务方经
自备 SDK/HTTP 客户端自组 PKCE 三步（对齐 Kotlin 侧成品流形状；kit 不
上移——渠道凭证交换是宿主与渠道的私务）：① 组服务端 authorize 跳转 URL（生成
PKCE verifier + state 存宿主待定态缓存；`tenant_code` 可随 URL 预填）；②
callback 验 state → 授权码 + verifier 换 token → **token 不落 URL**：生成一次性
exchange code 存宿主缓存，302 回 console；③ console 拿 code 换 token，后续
验签走宿主 SDK 的 JWT 验签能力（RS256 + kid 缓存）。

## 跨引擎契约套件（TCK，2026-10 治理面）

「一个契约面」的语义锁定不再靠人工比对：`iam/contract` 包（形态对齐 Kotlin
unilibs-iam 的 `tck/` testFixtures 契约基类）把共享断言写一次，由执行位各自
构造 fixture 执行同一用例——kit 内置 local 执行位，业务方自建 `api.Service`
实现（如远端服务端适配）可同样驱动。

- **套件形态**：Go 无继承，以 `RunXxxSuite(t, fixture)` 函数暴露。
  `RunServiceSuite`（常规入口）= 身份目录面（`RunIdentitySuite`：Register/
  Count/Get/GetByIdentifier/ListByIDs/UpdateProfile）+ 凭证会话面
  （`RunCredentialSuite`：Login/Verify/Logout/ChangePassword/ResetPassword）+
  能力面（`RunCapabilitySuite`：AssignRoles/ListRoleNames、VerifyMFA、
  SelectTenant、ExchangeSession、EnsureIdentity）——先锁 api.Service 17 方法
  主链路；共享断言只取实现间语义交集（如 ListByIDs 按 Go 契约「命中即返、
  未命中不占位」，不锁 Kotlin resolveBatch 的保序占位语义；口令强度策略是
  local 配置/服务端权威，不进共享契约）。
- **执行位**：local 行（`local/contract_test.go`，sqlite 内存库进程内恒跑）；
  业务方行——对**真实远端服务端**驱动自实现：宿主自建测试构造 fixture 并调用
  `RunXxxSuite`，环境门控对齐 Kotlin assumption 语义——远端地址/租户/凭据等
  环境素材任一未配置即显式 `t.Skip`（报告可见 skip，绝不以桩替跑伪造绿；
  用例数据以 `tck-` 前缀随机后缀隔离）。MFA/租户选择场景另需可用的真实账号
  素材；环境变量名由宿主适配层自定。
- **能力面三态口径**（缺席声明，对齐 Kotlin `supportsXxx()` 钩子）：
  结构性缺席（布尔 false / 场景 nil）→ 套件锁死「必须类型化 501
  `ErrNotImplemented` 拒绝」——静默成功即假绿；面在位但素材未配置 →
  显式 skip；面在位且素材齐 → 行为断言全量执行。local 行：角色治理/
  兑换/静默建档/登出吊销（opaque）在位，租户选择为结构性缺席（未装租户
  扩展）；**MFA 自 2026-10 MFA 批次起双执行位**——内核行仍锁缺席 501
  （零值路径），`local/contract_test.go` 另设 local+MFA 执行位（钉死时钟 +
  固定 RFC 向量密钥，场景动态码恒定，`mfa_gate` 行为断言全量执行）。远端
  适配行按环境素材执行 MFA/租户选择，登出吊销缺席（jti 黑名单在服务端，
  本地 Verify 不感知——文档化差异）。
- 自实现 `api.Service` 的宿主可直接 import `iam/contract` 跑同一套断言锁
  自己的实现（套件只依赖 api + 标准库，不 import base/rest）。

## 配置参考

| 配置 | 默认 | 说明 |
|---|---|---|
| `mode` | `local` | `local`（唯一档；传入其他值报 500「未知模式（支持 local）」） |
| `localiam.token_mode` | `opaque` | `opaque`（可吊销，**推荐**——强一致同 Kotlin local）/ `jwt`（无状态，需 `jwt_secret`；登出无效、换租户旧 token 存活到 TTL、会话管理面 501，取舍见「双令牌模式一致性取舍」节） |
| `localiam.token_ttl` | 168h | 会话/JWT 有效期 |
| `localiam.token_sliding` | `false` | opaque 会话滑动续期：验签命中即把过期重置为 now+TTL（活跃即续命，连续不活跃满 TTL 失效）；jwt 模式无意义 |
| `localiam.bcrypt_cost` | 10 | 密码哈希成本。**推荐 ≥12**（对齐 Kotlin IamCredentialService 固定 cost 12，等保合规要求；不改配置直接上线即带弱默认） |
| `localiam.password_min_len` | 6 | 密码最小长度。**推荐 ≥8**（对齐 Kotlin 8-64 位策略）；64 位上限 kit 不内置，宿主入参校验层补一行 |
| `localiam.login_max_failures` | 5 | 登录节流：窗口内密码失败达上限即锁定（正确密码也 429 `ErrTooManyRequests`），成功登录清零。`0`→默认；负数→关闭。仅 local 模式且身份存储实现 `LoginThrottleStore`（默认 GORM store 已实现）时生效；标识未命中的 401 不计数（防撒网撞库灌表） |
| `localiam.login_fail_window` | 15m | 失败计数窗口：距上次失败超过该时长计数归零（滑动衰减），届时新失败从 1 重新累计 |
| `localiam.mfa_issuer` | `iam` | TOTP otpauth 迁移 URL 的 issuer 段（认证器展示的发行方名；纯展示参数，宿主应配成产品名——Kotlin 侧为硬编码其自家产品名的同款基建化表达） |

装配级配置（非 yaml，经 `Deps`/`Option` 注入）：`Deps.PhoneCrypto`
（`localiam.NewPhoneCrypto(masterKey, pepper)`，各 32 字节且相互独立；nil = 不
装配 = phone 明文落库，合规边界见「手机号静态加密」节；存量回填
`localiam.RunPhoneCryptoBackfill` 由宿主启动 HTTP 前最早调用，迁移
`0006_phone_crypto.up.sql` 先行）；`Deps.TotpStore` + `Deps.PendingTokenStore`
成对非 nil（或 `localiam.WithMFA`）激活 local TOTP MFA（见专节；迁移
`0007_mfa_totp.up.sql` 先行）。

## 本期不做

refresh 端点（对接远端服务端时在服务端侧把应用令牌 TTL 配长到与 `token_ttl` 相当）；
外部身份兑换（微信 jscode2session 等）在 local 模式经 `ExchangeSession` 信任缝接入——
宿主自验外部凭证后服务端内部调用，**绝不映射到公开 HTTP 端点**（远端适配 501）；
外部身份静默建档经 `EnsureIdentity` 走同一条信任缝（get-or-create，远端适配 501）；
Redis 多实例登录限流/锁定计数器（local 单实例已内建标识符锁定：`login_max_failures`
窗口计数落 `iam_login_failures` 表，pg 等共享存储天然跨实例；Redis 分布式计数与 IP 维度
留给宿主侧）；local 模式的 MFA（TOTP）**已随 MFA/会话批次交付**（`localiam.WithMFA` 装配
激活，挑战态复用 iam_pending_tokens，见上文专节；未装配仍 501）；远端适配的
MFA/租户选择两门由业务方在适配层对接服务端（见「对接远端身份服务端」节）；
**远端适配的 MFA 自管理面不做**（setup/enable/
disable 权威在服务端侧，`svc.(api.MFAService)` 断言失败即缺席——不代理
服务端的 MFA enroll 端点）；**totp_secret 静态加密不做**（Kotlin P0 的 `v1:` AES-GCM
密文懒迁移不随本批上移——Go 侧 PhoneCrypto 覆盖面仅 phone 列；需要时占 0008 迁移拓宽
列宽并复用 PhoneCrypto 加密通道）；**会话设备元数据（ip/UA）不做**（iam_sessions 无
这些列，Go 无隐式请求上下文——Kotlin 的 RequestContextHolder 采集在 kit 改为宿主
HTTP 层职责；需要设备指纹的宿主在签发侧自行扩展会话表）；EIAM 扩展域的多标识已随批次三交付
（local 模式，见上文专节；**merge/retire 不做**——多身份按 identity+membership
建模，业务数据永不跨身份合并）；机器身份与 Agent AIC 登记已随批次四交付
（local 模式，见上文专节；AIC 段级结构校验不做——权威在 agent 身份登记
服务端；服务端侧 Agent 生命周期新轨不在契约）；**Agent 归属 owner 主体不做**
——kit 维持 AIC 登记轨（五态、无归属主体），与 Kotlin `registerAgent
(TenantRef, SubjectRef owner, …)` 的 owner 自助面模型是有意分歧（消费方尚无
自助面需求；后续需要时占 0005 迁移加 `owner_identity_id`，见批次四节）；
远端适配的组织成员挂载/查询（SetOrgMembers/ListOrgMembers）可恒 501（服务端
成员挂载端点与 kit 的 uuid-only 契约冲突，待服务端修整后接入）；远端适配的
角色治理恒 501（权威在服务端）。
数据范围与远端服务端 wire 层 Int level 的映射维持文档化待定（远端适配恒
all＝DataScope 空，不跨界）；
审计与 PII 揭示能力面已随审计批次交付（`api.AuditSink`/`api.AuditService`/
`api.PiiRevealService` + local 落库 `iam_audit_logs`/`iam_pii_reveal_logs`，
见上文专节）；**引擎内关键动作的自动审计埋点不做**——`AuditSink` 是通用
留痕出口，Login/Logout 等引擎动作自动写审计行的埋点清单在 Kotlin 权威侧
同样只有出口契约而无引擎埋点实现，kit 不擅自发明动作集，宿主按需在业务层
经 `RecordAudit` 留痕；远端适配审计/PII 两方法面可恒 501（权威在服务端
侧）；审计/PII 读面只提供 `ListAll` 全量回放（分页、轮转/归档策略归宿主）；
PII 留痕的 DENIED 行不做（判权失败本就不写留痕，status 列成功行恒 200）；
契约套件（TCK）的 EIAM/Org/Machine 扩展面（`api.EIAMService`/`api.OrgService`
等方法面）暂未入套——本期先锁 api.Service 17 方法主链路，扩展面随后续批次；
手机号静态加密已随凭证批次交付（`localiam.PhoneCrypto` + `WithPhoneCrypto`/
`Deps.PhoneCrypto` + 回填 `RunPhoneCryptoBackfill` + 迁移 0006，见上文专节），
**主标识列 identifier 的静态加密不做**（格式宿主自定义，两级解析第一级与
唯一索引按明文执法——宿主以手机号作主标识时该列明文，README 专节已声明
边界）；**iam_identities.phone_idx 唯一索引不做**（Go 侧 phone 是档案投影
非登录键、从无唯一约束，与 Kotlin 的 enterprise 级 phone 唯一是方言差异，
见 0006 注释）；**密钥轮换/重加密工具不做**（换 pepper/主密钥须停写重算
重填，运维口径归宿主）；**口令 64 位上限不内置**（kit 校验仅最小长度，
推荐值与宿主侧补法见「手机号静态加密」节尾）；**jwt 吊销（jti 黑名单）不做**
（确需可吊销直接用 opaque 缺省档，两档取舍见「双令牌模式一致性取舍」节）；
**公开注册面的幂等并入不做**（`Register` 维持标识冲突 409，与 Kotlin
`register` 的 `created=false` 幂等并入为文档化分歧；管理/导入的批量幂等建档
走 `api.MemberBatchService` 内部信任缝，见批次一节）；**角色实体 CRUD 面不做**
（kit 决议防双事实源——动态角色走宿主自建角色表 + `PermissionResolver` 钩子
组装，见批次二节）；**企微等渠道免密登录成品流程与首绑 bindToken 流不做**
（宿主经信任缝原语组装，见「渠道免密登录与远端 SSO」节）；**远端 SSO 的
OIDC+PKCE 引导链不上移**（业务方经自备 SDK/客户端自组三步，同节）。

## 评审修复（2026-10-06）

独立评审修复记录（本 kit 范围内）：
迁移 0003_eiam→**0004_eiam** 改名（与既有 0003_login_failures 的
(domain,version) 冲突，附守卫测试防再犯）；pg/mysql 迁移 SQL 在 docker
临时库实跑 fresh+upgrade 四路径全通（存量行 ALTER 默认回填核验）。
