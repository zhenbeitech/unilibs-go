package local

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/golang-jwt/jwt/v5"

	api "code.zhenbei.tech/unilibs/iam/api"
)

// SessionIssuer 负责会话令牌的签发、还原与吊销。两种实现：
// JWTIssuer（无状态 HS256）与 OpaqueIssuer（会话表）。
type SessionIssuer interface {
	// Issue 签发令牌。opaque 实现在此落会话行，principal 必须已带解析好的权限码。
	Issue(ctx context.Context, principal *api.Principal, now time.Time) (token string, expiresAt time.Time, err error)
	// Resolve 把令牌还原为 Principal。now 为当前时刻（引擎注入，测试可拨钟）：
	// jwt 实现用它做 exp 校验；opaque 实现用它判定过期与滑动续期。jwt 实现只填
	// Identity.ID（引擎随后补齐身份与权限码）；opaque 实现填 Identity.ID、
	// SessionID 与冻结的 PermissionCodes（非 nil，可为空切片）。
	Resolve(ctx context.Context, token string, now time.Time) (*api.Principal, error)
	// Revoke 吊销令牌，必须幂等。jwt 实现无吊销能力，恒返回 nil。
	Revoke(ctx context.Context, token string) error
}

// JWTIssuer 是无状态 HS256 会话令牌（alg/exp/sub 约定）。
type JWTIssuer struct {
	secret []byte
	ttl    time.Duration
}

func NewJWTIssuer(secret string, ttl time.Duration) *JWTIssuer {
	return &JWTIssuer{secret: []byte(secret), ttl: ttl}
}

type jwtClaims struct {
	jwt.RegisteredClaims
	// EIAM 扩展 claims（DESIGN-EIAM §4.5）：tier/tenant_code/data_scope/ptype，
	// 空值省略——旧令牌不含这些键，Resolve 读到零值 = 旧行为。
	Tier        string `json:"tier,omitempty"`
	TenantCode  string `json:"tenant_code,omitempty"`
	DataScope   string `json:"data_scope,omitempty"`
	PrincipalTy string `json:"ptype,omitempty"`
}

func (j *JWTIssuer) Issue(_ context.Context, principal *api.Principal, now time.Time) (string, time.Time, error) {
	exp := now.Add(j.ttl)
	c := jwtClaims{RegisteredClaims: jwt.RegisteredClaims{
		Subject:   principal.ID,
		IssuedAt:  jwt.NewNumericDate(now),
		ExpiresAt: jwt.NewNumericDate(exp),
	},
		Tier: principal.Tier, TenantCode: principal.TenantCode,
		DataScope: principal.DataScope, PrincipalTy: principal.PrincipalType,
	}
	t, err := jwt.NewWithClaims(jwt.SigningMethodHS256, c).SignedString(j.secret)
	return t, exp, err
}

func (j *JWTIssuer) Resolve(_ context.Context, token string, now time.Time) (*api.Principal, error) {
	var c jwtClaims
	_, err := jwt.ParseWithClaims(token, &c, func(t *jwt.Token) (any, error) {
		if t.Method != jwt.SigningMethodHS256 {
			return nil, fmt.Errorf("unexpected signing method: %v", t.Header["alg"])
		}
		return j.secret, nil
	}, jwt.WithTimeFunc(func() time.Time { return now }))
	if err != nil {
		return nil, api.ErrUnauthorized
	}
	if c.Subject == "" {
		return nil, api.NewError(401, "token missing subject")
	}
	return &api.Principal{
		Identity:      api.Identity{ID: c.Subject},
		Tier:          c.Tier,
		TenantCode:    c.TenantCode,
		DataScope:     c.DataScope,
		PrincipalType: c.PrincipalTy,
	}, nil
}

func (j *JWTIssuer) Revoke(context.Context, string) error { return nil }

// RevokeByIdentity 按 subject 批量吊销（machine retire 的 opaque 会话作废
// 通道）。JWT 无吊销能力：恒 nil——断流改由 Verify 的状态面执法（§4.5
// 文档化差异）。
func (j *JWTIssuer) RevokeByIdentity(context.Context, string) error { return nil }

// OpaqueIssuer 是不透明令牌：随机 UUID 即会话主键，权限码在签发时冻结进会话行。
// sliding=true 时启用滑动续期（对齐"活跃即续命"的宿主产品语义）：Resolve 命中
// 即把过期时刻重置为 now+ttl，活跃用户无感，连续不活跃满 ttl 后会话失效；
// 续期落盘失败被忽略，不阻断本次鉴权。滑动要求 store 实现 SessionToucher。
type OpaqueIssuer struct {
	sessions SessionStore
	toucher  SessionToucher // sessions 实现 SessionToucher 时非 nil
	ttl      time.Duration
	sliding  bool
}

func NewOpaqueIssuer(sessions SessionStore, ttl time.Duration, sliding bool) *OpaqueIssuer {
	t, _ := sessions.(SessionToucher)
	return &OpaqueIssuer{sessions: sessions, toucher: t, ttl: ttl, sliding: sliding}
}

func (o *OpaqueIssuer) Issue(ctx context.Context, principal *api.Principal, now time.Time) (string, time.Time, error) {
	token := api.NewUUID()
	exp := now.Add(o.ttl)
	err := o.sessions.Create(ctx, &SessionRecord{
		ID: token, IdentityID: principal.ID,
		PermissionCodes: principal.PermissionCodes,
		BackendTier:     principal.Tier, TenantCode: principal.TenantCode,
		DataScope: principal.DataScope, PrincipalType: principal.PrincipalType,
		CreatedAt: now, ExpiresAt: exp,
	})
	if err != nil {
		return "", time.Time{}, err
	}
	return token, exp, nil
}

func (o *OpaqueIssuer) Resolve(ctx context.Context, token string, now time.Time) (*api.Principal, error) {
	sess, err := o.sessions.Get(ctx, token)
	if err != nil {
		// 不存在与过期同义（Get 已归一为 ErrNotFound），对调用方统一 401 语义。
		if errors.Is(err, api.ErrNotFound) {
			return nil, api.ErrUnauthorized
		}
		return nil, err
	}
	if o.sliding && o.toucher != nil {
		_ = o.toucher.TouchSession(ctx, token, now.Add(o.ttl))
	}
	return &api.Principal{
		Identity:        api.Identity{ID: sess.IdentityID},
		SessionID:       sess.ID,
		PermissionCodes: sess.PermissionCodes,
		Tier:            sess.BackendTier,
		TenantCode:      sess.TenantCode,
		DataScope:       sess.DataScope,
		PrincipalType:   sess.PrincipalType,
	}, nil
}

func (o *OpaqueIssuer) Revoke(ctx context.Context, token string) error {
	return o.sessions.Delete(ctx, token)
}

// RevokeByIdentity 作废某身份（人类 identity uuid 或 machine uuid）的全部
// opaque 会话——machine retire 的批量断流通道（DeleteByIdentity 同款语义）。
func (o *OpaqueIssuer) RevokeByIdentity(ctx context.Context, identityID string) error {
	return o.sessions.DeleteByIdentity(ctx, identityID)
}
