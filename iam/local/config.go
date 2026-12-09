// Package local 是 IAM 的本地（内嵌）实现：凭证(bcrypt)、会话(不透明令牌或 JWT)
// 与权限码。存储经 Store 接口注入——宿主可自备实现对接既有表，也可用本包的
// 默认 GORM 实现（iam_identities / iam_sessions / iam_role_assignments）开箱即用。
package local

import (
	"time"

	"golang.org/x/crypto/bcrypt"
)

// 令牌模式。
const (
	// TokenModeOpaque 默认：不透明 UUID 令牌 + 会话表，支持登出/吊销/全端踢出。
	TokenModeOpaque = "opaque"
	// TokenModeJWT 无状态 HS256 JWT，无吊销能力（Logout 恒 no-op）。
	TokenModeJWT = "jwt"
)

// 默认值。
const (
	DefaultTokenTTL    = 7 * 24 * time.Hour
	DefaultBcryptCost  = 10
	DefaultPasswordMin = 6
	// DefaultLoginMaxFailures / DefaultLoginFailWindow 登录节流默认值：
	// 窗口内累计 5 次密码失败即锁定，距上次失败 15 分钟无新失败则计数衰减归零。
	DefaultLoginMaxFailures = 5
	DefaultLoginFailWindow  = 15 * time.Minute
	// DefaultMFAIssuer 是 MFAIssuer 缺省值（TOTP otpauth URL 的发行方段）。
	DefaultMFAIssuer = "iam"
)

// Config 是 local 模式的全部配置；yaml 标签供宿主直接内嵌进自家配置结构。
type Config struct {
	// TokenMode 决定会话令牌形态：opaque（默认）或 jwt。
	TokenMode string `yaml:"token_mode"`
	// JWTSecret 仅 jwt 模式使用（HS256 密钥）。
	JWTSecret string `yaml:"jwt_secret"`
	// TokenTTL 令牌有效期：opaque 会话与 JWT 的 exp 都用它。默认 7 天。
	TokenTTL time.Duration `yaml:"token_ttl"`
	// TokenSliding 启用 opaque 会话滑动续期：每次验签命中都把过期时刻重置为
	// now+TokenTTL（活跃用户无感，连续不活跃满 TTL 后失效）。仅 opaque 模式
	// 生效；默认 false（签发后固定过期）。jwt 模式无状态，滑动无意义。
	TokenSliding bool `yaml:"token_sliding"`
	// BcryptCost 默认 10。
	BcryptCost int `yaml:"bcrypt_cost"`
	// PasswordMinLen 密码最小长度，默认 6。
	PasswordMinLen int `yaml:"password_min_len"`
	// LoginMaxFailures 登录节流：窗口内密码失败达到该次数后锁定（正确密码也
	// 返回 429），成功登录清零。0 → DefaultLoginMaxFailures；<0 → 显式关闭。
	// 仅 local 模式且身份存储实现 LoginThrottleStore 时生效。
	LoginMaxFailures int `yaml:"login_max_failures"`
	// LoginFailWindow 失败计数窗口：距上次失败超过该时长计数归零；<=0 →
	// DefaultLoginFailWindow。
	LoginFailWindow time.Duration `yaml:"login_fail_window"`
	// MFAIssuer 是 TOTP otpauth 迁移 URL 的 issuer 段（认证器 App 里展示的
	// 发行方名，2026-10 MFA 批次）。纯展示参数，不参与验证语义；空 →
	// DefaultMFAIssuer。宿主应配成产品名（Kotlin 侧为硬编码其自家产品名的
	// 同款基建化表达——kit 业务无关，不自持宿主品牌）。
	MFAIssuer string `yaml:"mfa_issuer"`
}

// normalized 补齐默认值并校验必填项。
func (c Config) Normalize() (Config, error) {
	if c.TokenMode == "" {
		c.TokenMode = TokenModeOpaque
	}
	if c.TokenMode != TokenModeOpaque && c.TokenMode != TokenModeJWT {
		return c, errConfig("local.token_mode 必须是 opaque 或 jwt")
	}
	if c.TokenTTL <= 0 {
		c.TokenTTL = DefaultTokenTTL
	}
	if c.BcryptCost <= 0 {
		c.BcryptCost = DefaultBcryptCost
	}
	if c.BcryptCost < bcrypt.MinCost || c.BcryptCost > bcrypt.MaxCost {
		return c, errConfig("local.bcrypt_cost 超出 bcrypt 允许范围")
	}
	if c.PasswordMinLen <= 0 {
		c.PasswordMinLen = DefaultPasswordMin
	}
	if c.LoginMaxFailures == 0 {
		c.LoginMaxFailures = DefaultLoginMaxFailures
	}
	if c.LoginFailWindow <= 0 {
		c.LoginFailWindow = DefaultLoginFailWindow
	}
	if c.TokenMode == TokenModeJWT && c.JWTSecret == "" {
		return c, errConfig("local.jwt 模式必须配置 jwt_secret")
	}
	if c.MFAIssuer == "" {
		c.MFAIssuer = DefaultMFAIssuer
	}
	return c, nil
}
