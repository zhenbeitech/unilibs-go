package iam

import (
	"gorm.io/gorm"

	api "code.zhenbei.tech/unilibs/iam/api"

	localiam "code.zhenbei.tech/unilibs/iam/local"
)

// 模式常量，对应配置 api.mode。缺省（空串）按 local 处理。
const (
	ModeLocal = "local"
)

// Config 是工厂配置，yaml 标签供宿主直接内嵌。
type Config struct {
	Mode  string          `yaml:"mode"`
	Local localiam.Config `yaml:"local"`
}

// Deps 是工厂依赖：存储可整体自备（对接宿主既有表），也可只给 DB 用默认
// GORM store（iam_identities / iam_sessions / iam_role_assignments）。
type Deps struct {
	// IdentityStore 身份主数据存储；nil 时用 DB 上的默认实现。
	IdentityStore api.IdentityStore
	// SessionStore 不透明会话存储；opaque 模式且为 nil 时用 DB 上的默认实现。
	SessionStore localiam.SessionStore
	// RoleStore 角色授权存储；nil 时用 DB 上的默认实现（无 DB 则无角色能力）。
	RoleStore localiam.RoleAssignmentStore
	// DB 用于构造上述缺省存储；任一存储为 nil 时必填。
	DB *gorm.DB
	// Registry 静态"角色→权限码"映射；可空。
	Registry *api.PermissionRegistry
	// Resolver 宿主自定义权限钩子；可空。仅 local 模式消费。
	Resolver localiam.PermissionResolver
	// ---- EIAM 扩展依赖（DESIGN-EIAM §4.1）：零值 = 不装配（内核/CIAM 模式，
	// 零值路径与现状逐字节等价）。要启用租户扩展须三件套同给——
	// 想用默认 GORM 实现时传 localiam.NewGormTenantStore(db) 等构造。 ----
	// TenantStore 租户注册表（iam_tenants）；与 MemberStore/PendingTokenStore
	// 同批注入才激活多租户门与 SelectTenant。
	TenantStore api.TenantStore
	// MemberStore 成员关系存储（iam_members）。
	MemberStore api.MemberStore
	// PendingTokenStore 挑战态一次性中间凭证存储（iam_pending_tokens）。
	PendingTokenStore api.PendingTokenStore
	// RoleScopeStore "角色 → 数据范围"存储（iam_role_scopes）；nil = 不装配
	// （登录不冻结 DataScope，恒空 = all）。默认实现 localiam.NewGormRoleScopeStore(db)。
	RoleScopeStore api.RoleScopeStore
	// Org 组织架构域独立装配（DESIGN-EIAM §4.1）；nil = 不装配（OrgService
	// 方法面 501）。默认实现：&localiam.OrgStores{Orgs: localiam.NewGormOrgStore(db),
	// Members: localiam.NewGormOrgMemberStore(db)}。
	Org *localiam.OrgStores
	// IdentifierStore 多标识目录（DESIGN-EIAM §2.5，iam_identifiers）；nil =
	// 不装配（登录键只查主标识列，内核语义；携带标识的 Register/EnsureMember
	// → 501）。默认实现 localiam.NewGormIdentifierStore(db)。
	IdentifierStore api.IdentifierStore
	// MachineStore/AgentIdentityStore 机器身份与 AIC 登记（DESIGN-EIAM
	// §2.7，iam_machines/iam_agent_identities）；两者需同批非 nil 才装配
	// （localiam.WithMachines）。nil = 不装配（机器面方法 501，LoginMachine
	// 不可用）。默认实现 localiam.NewGormMachineStore(db) /
	// localiam.NewGormAgentStore(db)。
	MachineStore       api.MachineStore
	AgentIdentityStore api.AgentIdentityStore
	// ---- 审计与 PII 揭示（2026-10 审计批次）：零值 = 不装配（对应方法面
	// 501，与上述扩展依赖同款纪律）。 ----
	// AuditSink 审计出口（iam_audit_logs，append-only）；nil = 不装配
	//（api.AuditService.RecordAudit → 501）。默认实现 localiam.NewGormAuditSink(db)。
	AuditSink api.AuditSink
	// PiiRevealLogStore PII 揭示留痕存储（iam_pii_reveal_logs，append-only，
	// 不记原文）；nil = 不装配（api.PiiRevealService.RevealPii → 501，与
	// 「在位无权 403」语义分开）。默认实现 localiam.NewGormPiiRevealLogStore(db)。
	PiiRevealLogStore api.PiiRevealLogStore
	// ---- 手机号静态加密（2026-10 凭证批次）：nil = 不装配（phone 与
	// phone 型标识值明文落库，现行为；合规边界见 iam/README.md）。----
	// PhoneCrypto 是 AES-256-GCM 密文 + HMAC-SHA256 盲索引套件（pepper 独立
	// 于主密钥，各 32 字节）：local 模式注入 WithPhoneCrypto（默认 GORM 身份/
	// 标识存储获得加密通道，phone 等值查询改走盲索引列）。存量明文行须在启动
	// HTTP 前最早调用 localiam.RunPhoneCryptoBackfill 幂等回填（迁移
	// local/migrations/{pg,mysql}/0006_phone_crypto.up.sql 先行应用）。
	PhoneCrypto *localiam.PhoneCrypto
	// ---- local TOTP MFA（2026-10 MFA 批次）：成对装配才激活（对齐
	// MachineStore/AgentIdentityStore 先例）——TotpStore 与 PendingTokenStore
	// 同批非 nil 才注入 localiam.WithMFA；nil = 不装配（MFA 自管理面 501、
	// 登录无 MFA 门，零值路径与现状逐字节等价）。----
	// TotpStore 是身份行 totp_secret/totp_enabled 列的读写通道（默认
	// GormIdentityStore 已实现 localiam.TotpStore，传 localiam.NewGormIdentityStore(db)
	// 或复用 IdentityStore 字段的实现即可）；挑战态复用 iam_pending_tokens
	//（与租户三件套共表不共装配——只装 MFA 时无需给 TenantStore/MemberStore）。
	TotpStore localiam.TotpStore
}

// New 是模式工厂：按 cfg.Mode 装配 local 实现。
func New(cfg Config, deps Deps) (api.Service, error) {
	switch cfg.Mode {
	case "", ModeLocal:
		return newLocal(cfg, deps)
	default:
		return nil, api.NewError(500, "iam: 未知模式 "+cfg.Mode+"（支持 local）")
	}
}

func newLocal(cfg Config, deps Deps) (api.Service, error) {
	db, err := requireDB(deps, deps.IdentityStore == nil || deps.SessionStore == nil || deps.RoleStore == nil)
	if err != nil {
		return nil, err
	}
	identities := deps.IdentityStore
	if identities == nil {
		identities = localiam.NewGormIdentityStore(db)
	}
	sessions := deps.SessionStore
	if sessions == nil {
		sessions = localiam.NewGormSessionStore(db)
	}
	roles := deps.RoleStore
	if roles == nil {
		roles = localiam.NewGormRoleStore(db)
	}
	norm, err := cfg.Local.Normalize()
	if err != nil {
		return nil, err
	}
	var issuer localiam.SessionIssuer
	switch norm.TokenMode {
	case localiam.TokenModeJWT:
		issuer = localiam.NewJWTIssuer(norm.JWTSecret, norm.TokenTTL)
	default:
		issuer = localiam.NewOpaqueIssuer(sessions, norm.TokenTTL, norm.TokenSliding)
	}
	opts := append([]localiam.Option{
		localiam.WithRoles(roles),
		localiam.WithRegistry(deps.Registry),
		localiam.WithResolver(deps.Resolver),
	}, eiamOptions(deps)...)
	engine, err := localiam.NewEngine(norm, identities, issuer, opts...)
	if err != nil {
		return nil, err
	}
	return engine, nil
}

// eiamOptions 只在对应依赖非 nil 时注入扩展 Option（零值 = 不装配，
// DESIGN-EIAM §4.1 的逐字节等价要求）。租户三件套需同批给全才激活。
func eiamOptions(deps Deps) []localiam.Option {
	var opts []localiam.Option
	if deps.TenantStore != nil && deps.MemberStore != nil && deps.PendingTokenStore != nil {
		opts = append(opts, localiam.WithTenants(deps.TenantStore, deps.MemberStore, deps.PendingTokenStore))
	}
	if deps.RoleScopeStore != nil {
		opts = append(opts, localiam.WithRoleScopes(deps.RoleScopeStore))
	}
	if deps.Org != nil {
		opts = append(opts, localiam.WithOrgs(deps.Org))
	}
	if deps.IdentifierStore != nil {
		opts = append(opts, localiam.WithIdentifiers(deps.IdentifierStore))
	}
	if deps.MachineStore != nil && deps.AgentIdentityStore != nil {
		opts = append(opts, localiam.WithMachines(deps.MachineStore, deps.AgentIdentityStore))
	}
	if deps.AuditSink != nil {
		opts = append(opts, localiam.WithAuditSink(deps.AuditSink))
	}
	if deps.PiiRevealLogStore != nil {
		opts = append(opts, localiam.WithPiiRevealLogs(deps.PiiRevealLogStore))
	}
	if deps.PhoneCrypto != nil {
		opts = append(opts, localiam.WithPhoneCrypto(deps.PhoneCrypto))
	}
	// MFA 成对装配（2026-10 MFA 批次）：TotpStore + PendingTokenStore 同批
	// 非 nil 才激活（缺一 = 不装配，MFA 面 501）；与租户三件套判定独立
	//（PendingTokenStore 共表不共装配）。
	if deps.TotpStore != nil && deps.PendingTokenStore != nil {
		opts = append(opts, localiam.WithMFA(deps.TotpStore, deps.PendingTokenStore))
	}
	return opts
}

func requireDB(deps Deps, needed bool) (*gorm.DB, error) {
	if !needed {
		return deps.DB, nil
	}
	if deps.DB == nil {
		return nil, api.NewError(500, "iam: 未注入存储实现时必须提供 Deps.DB")
	}
	return deps.DB, nil
}
