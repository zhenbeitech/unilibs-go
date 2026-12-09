package api

import "strings"

// Tier 是管理面层级（路由准入受众），与 RBAC 权限码正交。
// tier 判定双通道（DESIGN-EIAM §2.2）：(a) 身份行 backend_tier 列（建号时定，
// LoginInTier 校验）；(b) 登录端点隐含 tier（宿主路由层把路由前缀判定的层级
// 传入 LoginInTier.Tier）。tier 是会话属性：同一身份行可从不同端点登录持不同
// tier 会话。
type Tier string

const (
	TierPlatform   Tier = "platform"   // 平台运营面；远端服务端 claim tier=system
	TierEnterprise Tier = "enterprise" // 企业管理面；远端服务端 tier=tenant/workspace（缺省）
	TierWorkspace  Tier = "workspace"  // 受委外部工作面（如企业微信侧）；远端服务端 tier=workspace 且 space_code 委托域
	TierUser       Tier = "user"       // C 端用户面（消费者）
)

// URLPrefix 返回该层级的专属路由前缀（小写 code 同值）：
// platform→/platform、enterprise→/enterprise、workspace→/workspace、user→/user。
// 前缀由宿主在路由注册期与 Tier 常量成对维护；kit 只约定段匹配规则。
// 未知/空 Tier 返回空串（无专属前缀，MatchPath 恒 false）。
func (t Tier) URLPrefix() string {
	switch t {
	case TierPlatform:
		return "/platform"
	case TierEnterprise:
		return "/enterprise"
	case TierWorkspace:
		return "/workspace"
	case TierUser:
		return "/user"
	}
	return ""
}

// MatchPath 段精确匹配：path == prefix || strings.HasPrefix(path, prefix+"/")。
// 绝不用朴素 HasPrefix——WECOM 前缀（/wecom）是 wehook 的字符串前缀，朴素
// HasPrefix 会放行整个 /wehook/**。空/未知 Tier 恒 false。
func (t Tier) MatchPath(path string) bool {
	prefix := t.URLPrefix()
	if prefix == "" {
		return false
	}
	return path == prefix || strings.HasPrefix(path, prefix+"/")
}

// RequireTier 是守卫执行点（受众判定）：p 无会话身份 → ErrUnauthorized；
// p.Tier 与 want 不符 → ErrForbidden。它只管"能不能进这个面"，操作粒度的
// 权限码判定由宿主切面单独做（两个正交执行点）。
// 比较是严格相等：空 Tier（内核会话，未分层）不匹配任何层级（含 TierUser）——
// 分层路由面只放行显式持该层级的会话（fail-closed）。
// kit 只提供 MatchPath/RequireTier 两个原语；"tier → 前缀集"装配（含平台受众
// 别名前缀等）属宿主路由注册域机制，由宿主中间件用 MatchPath 组合实现，
// 别名表与路由 pattern 成对维护并由宿主测试锁定（设计裁剪：不进 api 面）。
func (p *Principal) RequireTier(want Tier) error {
	if p == nil || p.ID == "" {
		return ErrUnauthorized
	}
	if p.Tier != string(want) {
		return ErrForbidden
	}
	return nil
}
