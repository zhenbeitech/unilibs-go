package local

import (
	"context"
	"time"

	api "code.zhenbei.tech/unilibs/iam/api"
)

// 账号级会话管理面（2026-10 MFA/会话批次）：api.SessionAdminService 的
// local 实现。数据通道是 opaque 会话表（真源）——经 OpaqueIssuer 的
// SessionLister 能力（自备 SessionStore 未实现时 → 501，与「jwt 模式缺席
// 501」同款纪律）；行为对齐 Kotlin IamSessionStore 的 listByAccount/
// revokeOthers（脱敏标识、current 标记、吊销保留当前、僵尸 token 惰性清理）。

// SessionLister 是 SessionStore 的按身份列表能力（类型断言探测，
// SessionToucher 惯例）：账号级会话管理面（ListSessionsByIdentity/
// RevokeOtherSessions）的数据原语。实现应只返回未过期会话（已过期行顺带
// 删除——惰性清理，与 Get 同款纪律）。
type SessionLister interface {
	ListByIdentity(ctx context.Context, identityID string) ([]*SessionRecord, error)
}

// maskSessionID 是会话标识的脱敏展示（对齐 Kotlin SessionEntry.mask：前 8
// 字符 + "…"；过短原样）——只作标识，不回传完整凭据。
func maskSessionID(id string) string {
	if len(id) <= 8 {
		return id
	}
	return id[:8] + "…"
}

// issuerSessionLister 解析 issuer 的会话列表通道：仅 opaque 实现持有会话
// 真源（jwt 无吊销/无会话表 → 501，文档化差异）；opaque 但自备 store 未
// 实现 SessionLister → 501（不静默返回空列表）。
func (e *Engine) issuerSessionLister() (SessionLister, *OpaqueIssuer, error) {
	o, ok := e.issuer.(*OpaqueIssuer)
	if !ok {
		return nil, nil, api.ErrNotImplemented // jwt 模式：无会话真源
	}
	l, ok := o.sessions.(SessionLister)
	if !ok {
		return nil, nil, api.ErrNotImplemented // 自备 store 无列表原语
	}
	return l, o, nil
}

// ListSessionsByIdentity 列出该身份的全部活跃会话：currentSessionID 命中的
// 行标记 Current；SessionID 脱敏（前 8 字符 + "…"）；已过期行由存储层惰性
// 清理后不进列表（api 契约见 api/session_admin.go）。
func (e *Engine) ListSessionsByIdentity(ctx context.Context, identityID, currentSessionID string) ([]api.SessionInfo, error) {
	lister, _, err := e.issuerSessionLister()
	if err != nil {
		return nil, err
	}
	sessions, err := lister.ListByIdentity(ctx, identityID)
	if err != nil {
		return nil, err
	}
	out := make([]api.SessionInfo, 0, len(sessions))
	for _, s := range sessions {
		out = append(out, api.SessionInfo{
			SessionID: maskSessionID(s.ID),
			Current:   s.ID == currentSessionID,
			CreatedAt: s.CreatedAt,
			ExpiresAt: s.ExpiresAt,
		})
	}
	return out, nil
}

// RevokeOtherSessions 吊销该身份除 currentSessionID 外的全部活跃会话（踢出
// 其他设备），返回实际吊销数——以列表时点判定（Kotlin revokeOthers 的
// get-alive 同款时点语义）；current 保留。逐会话 Delete（幂等原语）。
func (e *Engine) RevokeOtherSessions(ctx context.Context, identityID, currentSessionID string) (int, error) {
	lister, o, err := e.issuerSessionLister()
	if err != nil {
		return 0, err
	}
	sessions, err := lister.ListByIdentity(ctx, identityID)
	if err != nil {
		return 0, err
	}
	revoked := 0
	for _, s := range sessions {
		if s.ID == currentSessionID {
			continue
		}
		if err := o.sessions.Delete(ctx, s.ID); err != nil {
			return revoked, err
		}
		revoked++
	}
	return revoked, nil
}

// ---- GormSessionStore 的 SessionLister 实现 ----

// ListByIdentity 按身份列出未过期会话（created_at 升序）；已过期行顺带删除
// （惰性清理，对齐 Kotlin listByAccount 的僵尸 token drop）。过期守卫在 Go
// 侧按绝对时刻判定（TouchSession 同款方言纪律：不下方言 SQL 时间比较）。
func (s *GormSessionStore) ListByIdentity(ctx context.Context, identityID string) ([]*SessionRecord, error) {
	var ms []SessionModel
	if err := s.db.WithContext(ctx).Where("identity_id = ?", identityID).
		Order("created_at").Order("id").Find(&ms).Error; err != nil {
		return nil, err
	}
	now := time.Now()
	out := make([]*SessionRecord, 0, len(ms))
	for _, m := range ms {
		if !m.ExpiresAt.After(now) {
			_ = s.db.WithContext(ctx).Delete(&SessionModel{}, "id = ?", m.ID).Error
			continue
		}
		out = append(out, &SessionRecord{
			ID: m.ID, IdentityID: m.IdentityID, PermissionCodes: m.PermissionCodes,
			BackendTier: m.BackendTier, TenantCode: m.TenantCode,
			DataScope: m.DataScope, PrincipalType: m.PrincipalType,
			CreatedAt: m.CreatedAt, ExpiresAt: m.ExpiresAt,
		})
	}
	return out, nil
}
