package api

import "context"

// Service 是 IAM 对宿主项目暴露的全部能力，local 与远端两种实现语义一致。
// 宿主项目把它当作唯一依赖面。
type Service interface {
	// Register 创建身份并设置初始密码，返回创建后的完整身份。标识冲突 → ErrConflict。
	Register(ctx context.Context, req *RegisterRequest) (*Identity, error)
	// Count 返回身份总数（宿主可用作"首个用户成为管理员"之类的引导约定）。
	Count(ctx context.Context) (int64, error)
	// Login 校验凭证并签发会话。标识或密码错误一律 ErrUnauthorized（不泄露存在性）；
	// 身份被禁用 → ErrForbidden；节流锁定（窗口内密码失败达上限，正确密码也拒）
	// → ErrTooManyRequests（仅 local 模式且身份存储支持登录节流时）。
	Login(ctx context.Context, req *LoginRequest) (*Session, error)
	// Verify 把令牌还原成已认证主体；令牌无效/过期 → ErrUnauthorized，身份被禁用 → ErrForbidden。
	Verify(ctx context.Context, token string) (*Principal, error)
	// Logout 吊销令牌。幂等：未知令牌也返回 nil。jwt 令牌模式无吊销能力，恒返回 nil。
	Logout(ctx context.Context, token string) error
	Get(ctx context.Context, identityID string) (*Identity, error)
	GetByIdentifier(ctx context.Context, identifier string) (*Identity, error)
	ListByIDs(ctx context.Context, identityIDs []string) ([]*Identity, error)
	UpdateProfile(ctx context.Context, identityID string, req *UpdateProfileRequest) (*Identity, error)
	ChangePassword(ctx context.Context, identityID string, req *ChangePasswordRequest) error
	// ResetPassword 管理面重置密码，不校验旧密码。
	ResetPassword(ctx context.Context, identityID, newPassword string) error
	// AssignRoles 整体替换身份的角色集（授权分配=整体替换，传空即清空）。
	// 角色 → 权限码由 PermissionRegistry
	// 静态映射，在下次 Login/Verify 时生效（已签发会话的码集已冻结）。
	// 注意：本组方法为 2026-10 新增，自实现 Service 的宿主需同步补齐（编译破坏）。
	AssignRoles(ctx context.Context, identityID string, roleNames []string) error
	// ListRoleNames 返回身份当前持有的角色名。
	ListRoleNames(ctx context.Context, identityID string) ([]string, error)
	// VerifyMFA 提交 MFA 动态码换真实会话：Login 返回 PendingError{Kind:
	// mfa_required} 后，以其 MFAToken（一次性中间凭证）+ 动态码调用。
	// local 模式自 MFA 批次（2026-10）落地：装配 MFA 扩展（localiam.WithMFA）后
	// 激活（挑战态复用 iam_pending_tokens，payload 冻结签发参数，语义见
	// iam/README「local TOTP MFA」节）；未装配仍 501。
	VerifyMFA(ctx context.Context, mfaToken, code string) (*Session, error)
	// SelectTenant 多租户选择登录：Login 返回 PendingError{Kind:
	// tenant_selection_required} 后，以 SelectionToken 免密路径（必须携带
	// Identifier，且其解析结果须与 token 背后的待选身份一致）或密码重登路径
	// 换目标租户的真实会话。
	// local 模式：装配租户扩展（WithTenants）后激活（SelectionToken 一次性、
	// 消费即焚；目标租户须在该身份活跃成员集），未装配仍 501（2026-10 EIAM
	// 批次落地，见 DESIGN-EIAM §4.2）。
	SelectTenant(ctx context.Context, req *SelectTenantRequest) (*Session, error)
	// ExchangeSession 无密码签发会话（"外部身份兑换"信任缝）：宿主在自验外部
	// 凭证（如微信 jscode2session 换得 openid）后，凭已存在的 identifier 直接
	// 签发会话——仅供服务端内部调用，绝不映射到公开 HTTP 端点。语义与 Login
	// 一致（权限码登录时解析冻结；被禁用 → ErrForbidden），差异只在凭证来源：
	// 身份不存在 → ErrNotFound（内部信任缝无枚举泄露面）。远端模式不支持
	// （凭证权威在外部身份服务，本地无凭据可代签）→ ErrNotImplemented。
	ExchangeSession(ctx context.Context, identifier string) (*Session, error)
	// EnsureIdentity 是外部身份静默建档的 get-or-create 信任缝：宿主自验外部
	// 凭证（如微信 jscode2session 换得 openid）后，服务端内部调用，绝不映射到
	// 公开 HTTP 端点。语义：
	//   - 命中既有身份 → 仅回填空缺字段：display_name/avatar 在既有值为空且
	//     请求值非空时才 Update；Attributes 键级只补缺失键，不覆盖既有值；
	//   - 未命中 → 创建（status=normal；PasswordHash 为空串，Login 对其恒
	//     401——bcrypt 对空口令摘要必败——该身份只能经本信任缝或既有会话进入）；
	//   - 并发建档撞唯一键 → 重取一次转回填路径（幂等收敛）。
	// 远端模式不支持（凭证权威在外部身份服务，本地不代建外部身份）→ ErrNotImplemented。
	EnsureIdentity(ctx context.Context, req *EnsureIdentityRequest) (*Identity, error)
}
