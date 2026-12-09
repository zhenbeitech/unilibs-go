package api

import (
	"context"
	"time"
)

// 账号级会话管理面（2026-10 MFA/会话批次）：「查看本账号全部会话」与「踢出
// 其他设备」两个账号安全设置页原语，语义对齐 Kotlin LocalAuthnService 的
// listSessions/revokeOtherSessions（L0 外、L1 实现的同款定位）。
//
// 接口满足形态沿用扩展接口纪律（EIAMService/MFAService 先例）：方法恒定义在
// *localiam.Engine 上——svc.(api.SessionAdminService) 断言对 local 工厂产物恒
// 成功；能力缺席由方法运行时行为表达：jwt 令牌模式无会话真源（与无吊销能力
// 的文档化差异一致）→ ErrNotImplemented（501）。
type SessionAdminService interface {
	// ListSessionsByIdentity 列出该身份的全部活跃会话（opaque 会话表是
	// 真源；已过期行不进列表且被惰性清理）。currentSessionID（调用方持有的
	// 当前会话令牌/ID）命中的行标记 Current——会话列表的「当前设备」标记。
	// SessionID 是脱敏展示（前 8 字符 + "…"），不回传完整凭据——只作标识。
	ListSessionsByIdentity(ctx context.Context, identityID, currentSessionID string) ([]SessionInfo, error)
	// RevokeOtherSessions 吊销该身份除 currentSessionID 外的全部活跃会话
	//（踢出其他设备，当前会话保留），返回实际吊销数（已过期会话不计入）。
	RevokeOtherSessions(ctx context.Context, identityID, currentSessionID string) (int, error)
}

// SessionInfo 是账号会话列表的脱敏行。Kotlin SessionItemResp 另有 ip/
// userAgent 设备元数据（登录时从请求上下文采集）；Go 会话行不落这些列
// （Go 无隐式请求上下文，采集面归宿主 HTTP 层），故不提供——需要设备指纹的
// 宿主在签发侧自行扩展会话表。
type SessionInfo struct {
	// SessionID 是脱敏后的会话标识（opaque 令牌前 8 字符 + "…"；短于 8 字符
	// 原样）。
	SessionID string    `json:"session_id"`
	Current   bool      `json:"current"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
}
