package local

// 滑动续期的时钟确定性测试：走假时钟的内存 SessionStore（实现 SessionToucher），
// 直接驱动 OpaqueIssuer——不经 gorm（其 Get 的过期判定用真实时钟，无法拨钟）。

import (
	"context"
	"sync"
	"testing"
	"time"

	api "code.zhenbei.tech/unilibs/iam/api"
)

type fakeSessionStore struct {
	mu      sync.Mutex
	rows    map[string]*SessionRecord
	now     func() time.Time
	touches int
}

func newFakeSessionStore(now func() time.Time) *fakeSessionStore {
	return &fakeSessionStore{rows: map[string]*SessionRecord{}, now: now}
}

var (
	_ SessionStore   = (*fakeSessionStore)(nil)
	_ SessionToucher = (*fakeSessionStore)(nil)
)

func (f *fakeSessionStore) Create(_ context.Context, sess *SessionRecord) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	cp := *sess
	f.rows[sess.ID] = &cp
	return nil
}

func (f *fakeSessionStore) Get(_ context.Context, token string) (*SessionRecord, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	sess, ok := f.rows[token]
	if !ok || !sess.ExpiresAt.After(f.now()) {
		delete(f.rows, token) // 过期惰性删除，与 Gorm 实现同语义
		return nil, api.ErrNotFound
	}
	cp := *sess
	return &cp, nil
}

func (f *fakeSessionStore) TouchSession(_ context.Context, token string, expiresAt time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	sess, ok := f.rows[token]
	if !ok || !sess.ExpiresAt.After(f.now()) {
		return api.ErrNotFound
	}
	sess.ExpiresAt = expiresAt
	f.touches++
	return nil
}

func (f *fakeSessionStore) Delete(_ context.Context, token string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.rows, token)
	return nil
}

func (f *fakeSessionStore) DeleteByIdentity(_ context.Context, identityID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for id, sess := range f.rows {
		if sess.IdentityID == identityID {
			delete(f.rows, id)
		}
	}
	return nil
}

// 滑动续期：每次 Resolve 命中都把过期时刻重置为 now+TTL——活跃会话跨越原过期点
// 仍有效，静默满 TTL 后失效；关闭滑动则原过期点一到即 401。
func TestOpaqueSlidingRenewal(t *testing.T) {
	ctx := context.Background()
	cur := time.Unix(1700000000, 0)
	now := func() time.Time { return cur }
	store := newFakeSessionStore(now)
	const ttl = 2 * time.Hour

	issuer := NewOpaqueIssuer(store, ttl, true)
	principal := &api.Principal{Identity: api.Identity{ID: "id-1"}, PermissionCodes: []string{"a"}}
	token, exp, err := issuer.Issue(ctx, principal, now())
	if err != nil {
		t.Fatalf("issue: %v", err)
	}
	if !exp.Equal(cur.Add(ttl)) {
		t.Fatalf("initial expiry = %v, want %v", exp, cur.Add(ttl))
	}

	// TTL 内正常
	cur = cur.Add(time.Hour)
	if _, err := issuer.Resolve(ctx, token, now()); err != nil {
		t.Fatalf("resolve within ttl: %v", err)
	}
	// 越过原过期点后仍有效：上次 Resolve 已把过期点顺延到 (t0+1h)+ttl；
	// 本步取 t0+2h59m（严格早于该过期点，避开 After 的严格边界）
	cur = cur.Add(2*time.Hour - time.Minute)
	p, err := issuer.Resolve(ctx, token, now())
	if err != nil {
		t.Fatalf("sliding should keep session alive past original expiry: %v", err)
	}
	if p.Identity.ID != "id-1" || p.SessionID == "" {
		t.Fatalf("principal shape = %+v", p)
	}
	// 静默满滑动后的 TTL（过期点已到 (t0+2h59m)+ttl）→ 401
	cur = cur.Add(2*time.Hour + time.Minute)
	if _, err := issuer.Resolve(ctx, token, now()); api.StatusCode(err) != 401 {
		t.Fatalf("resolve after idle = %v, want 401", err)
	}
	if store.touches == 0 {
		t.Fatal("sliding on but TouchSession never called")
	}
}

func TestOpaqueFixedExpiry(t *testing.T) {
	ctx := context.Background()
	cur := time.Unix(1700000000, 0)
	now := func() time.Time { return cur }
	store := newFakeSessionStore(now)
	issuer := NewOpaqueIssuer(store, 2*time.Hour, false)
	token, _, err := issuer.Issue(ctx, &api.Principal{Identity: api.Identity{ID: "id-1"}}, now())
	if err != nil {
		t.Fatalf("issue: %v", err)
	}
	cur = cur.Add(2*time.Hour + time.Minute) // 原过期点一过即失效
	if _, err := issuer.Resolve(ctx, token, now()); api.StatusCode(err) != 401 {
		t.Fatalf("fixed expiry resolve = %v, want 401", err)
	}
	if store.touches != 0 {
		t.Fatalf("sliding off but touches = %d", store.touches)
	}
}
