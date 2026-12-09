package local_test

import (
	"context"
	"errors"
	"testing"
	"time"

	api "code.zhenbei.tech/unilibs/iam/api"
	localiam "code.zhenbei.tech/unilibs/iam/local"
)

// 会话存储测试：sqlite 内存库 + 模块默认 GORM store，聚焦 TouchSession 的
// 过期守卫语义与时区健壮性（评审缺陷回归）。

// TouchSession 时区护栏：glebarez/sqlite 把 time.Time 落成带时区后缀的文本
// （go-sqlite formatTime），"expires_at > ?" 若在 SQL 侧做文本比较，存量行与
// 绑定参数书写时区不一致时会把未过期行误判为不可续期——宿主经 WithClock 注入
// UTC 时钟、绑定参数为本机区即触发（Kotlin 侧 TestTokenSlidingRenewal 东时区宿主
// SKIP 的根因）。守卫改为 Go 侧绝对时刻判定后，任意书写时区都必须正确续期。
// behindZone 相对宿主固定落后 13 小时：行文本钟面读数恒小于本地 now 的钟面
// 读数 → 修复前 SQL 文本比较恒判 false，在任何宿主时区都可确定性复现。
func TestTouchSessionGuardIgnoresWrittenTimezone(t *testing.T) {
	ctx := context.Background()
	db := newDB(t)
	store := localiam.NewGormSessionStore(db)
	now := time.Now()
	behind := time.FixedZone("behind", -13*3600)
	if err := store.Create(ctx, &localiam.SessionRecord{
		ID: "tok-tz", IdentityID: "id-1",
		CreatedAt: now.In(behind), ExpiresAt: now.Add(time.Hour).In(behind),
	}); err != nil {
		t.Fatalf("create: %v", err)
	}
	newExp := now.Add(2 * time.Hour)
	if err := store.TouchSession(ctx, "tok-tz", newExp); err != nil {
		t.Fatalf("touch: %v", err)
	}
	rec, err := store.Get(ctx, "tok-tz")
	if err != nil {
		t.Fatalf("get after touch: %v", err)
	}
	if !rec.ExpiresAt.Equal(newExp) {
		t.Fatalf("expires_at = %v, want touched to %v (absolute-time guard)", rec.ExpiresAt, newExp)
	}
}

// 守卫语义保持：过期行不可续期（留给 Get 惰性清理——若被误续期 Get 会成功）；
// 未知令牌幂等 nil（与旧 SQL 守卫 0 行更新的可观察行为一致）。
func TestTouchSessionExpiredAndUnknown(t *testing.T) {
	ctx := context.Background()
	db := newDB(t)
	store := localiam.NewGormSessionStore(db)
	now := time.Now()
	if err := store.Create(ctx, &localiam.SessionRecord{
		ID: "tok-exp", IdentityID: "id-1",
		CreatedAt: now, ExpiresAt: now.Add(-time.Minute),
	}); err != nil {
		t.Fatalf("create: %v", err)
	}
	if err := store.TouchSession(ctx, "tok-exp", now.Add(time.Hour)); err != nil {
		t.Fatalf("touch expired: %v", err)
	}
	if _, err := store.Get(ctx, "tok-exp"); !errors.Is(err, api.ErrNotFound) {
		t.Fatalf("get expired after touch = %v, want ErrNotFound (expired row untouched)", err)
	}
	if err := store.TouchSession(ctx, "no-such-token", now.Add(time.Hour)); err != nil {
		t.Fatalf("touch unknown = %v, want nil", err)
	}
}

// 引擎级滑动续期回归锁：宿主经 WithClock 注入 UTC 时钟（Kotlin 侧东时区宿主的
// 真实触发形态，TestTokenSlidingRenewal 记账 SKIP 的根因）时，签发行文本落
// UTC 区、旧 SQL 守卫 `expires_at > time.Now()` 的绑定参数落本机区——glebarez
// 跨区文本比较在东时区宿主上恒判 false，续期静默不生效（本用例断言
// after <= before 即红）。守卫改为 Go 侧绝对时刻判定后任意时区稳健；本机
// CST(+08:00) 实测旧实现必红，是「若退化为旧守卫该用例必红」的机械守卫。
// 驱动完整链路 Register→Login→Verify（Verify 经 token.go Resolve 命中即
// TouchSession(引擎 now+TTL)），断言落盘的过期时刻被真实推后。
func TestSlidingRenewalWithUTCClockSqlite(t *testing.T) {
	ctx := context.Background()
	db := newDB(t)
	sessions := localiam.NewGormSessionStore(db)
	svc, _ := newEngine(t, db,
		localiam.Config{TokenTTL: time.Hour, TokenSliding: true},
		localiam.WithClock(func() time.Time { return time.Now().UTC() }),
	)
	if _, err := svc.Register(ctx, &api.RegisterRequest{Identifier: "utc-clock", Password: "secret6"}); err != nil {
		t.Fatalf("register: %v", err)
	}
	sess, err := svc.Login(ctx, &api.LoginRequest{Identifier: "utc-clock", Password: "secret6"})
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	before, err := sessions.Get(ctx, sess.Token)
	if err != nil {
		t.Fatalf("get before verify: %v", err)
	}
	time.Sleep(10 * time.Millisecond)
	if _, err := svc.Verify(ctx, sess.Token); err != nil {
		t.Fatalf("verify: %v", err)
	}
	after, err := sessions.Get(ctx, sess.Token)
	if err != nil {
		t.Fatalf("get after verify: %v", err)
	}
	if !after.ExpiresAt.After(before.ExpiresAt) {
		t.Fatalf("sliding renewal not applied under UTC clock: expires_at %v -> %v, want strictly later (SQL text guard would skip the touch)", before.ExpiresAt, after.ExpiresAt)
	}
}
