package local_test

import (
	"context"
	"testing"
	"time"

	api "code.zhenbei.tech/unilibs/iam/api"
	localiam "code.zhenbei.tech/unilibs/iam/local"
)

// 登录节流（标识符维度锁定）：达上限后即使密码正确也 429；成功清零；窗口外
// 计数衰减；LoginMaxFailures<0 显式关闭；标识未命中的 401 不记录（防垃圾行）；
// 自备身份存储未实现 LoginThrottleStore 时整体降级关闭。

// newThrottleClock 返回可控时钟：*now 指针由测试推进。
func newThrottleClock() (now *time.Time, clock func() time.Time) {
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	now = &t0
	return now, func() time.Time { return *now }
}

// tryWrongLogin 打一次错误密码，返回错误（便于断言状态码）。
func tryWrongLogin(t *testing.T, svc api.Service, identifier string) error {
	t.Helper()
	_, err := svc.Login(context.Background(), &api.LoginRequest{Identifier: identifier, Password: "wrong!"})
	return err
}

// tryCorrectLogin 打一次正确密码。
func tryCorrectLogin(t *testing.T, svc api.Service, identifier, password string) error {
	t.Helper()
	_, err := svc.Login(context.Background(), &api.LoginRequest{Identifier: identifier, Password: password})
	return err
}

// TestLoginThrottleLockout 达上限后正确密码也 429（锁定先于凭证校验）。
func TestLoginThrottleLockout(t *testing.T) {
	now, clock := newThrottleClock()
	svc, _ := newEngine(t, newDB(t), localiam.Config{
		LoginMaxFailures: 3, LoginFailWindow: 15 * time.Minute,
	}, localiam.WithClock(clock))
	if _, err := svc.Register(context.Background(), &api.RegisterRequest{Identifier: "alice", Password: "pass123"}); err != nil {
		t.Fatalf("register: %v", err)
	}
	for i := 0; i < 3; i++ {
		*now = now.Add(time.Second)
		if code := api.StatusCode(tryWrongLogin(t, svc, "alice")); code != 401 {
			t.Fatalf("第 %d 次错误密码 = %d, want 401", i+1, code)
		}
	}
	*now = now.Add(time.Second)
	if code := api.StatusCode(tryCorrectLogin(t, svc, "alice", "pass123")); code != 429 {
		t.Fatalf("达上限后正确密码 = %d, want 429", code)
	}
}

// TestLoginThrottleDefaultLimit 零值配置开箱即得默认上限（Kotlin 侧装配不显式设值）。
func TestLoginThrottleDefaultLimit(t *testing.T) {
	now, clock := newThrottleClock()
	svc, _ := newEngine(t, newDB(t), localiam.Config{}, localiam.WithClock(clock))
	if _, err := svc.Register(context.Background(), &api.RegisterRequest{Identifier: "bob", Password: "pass123"}); err != nil {
		t.Fatalf("register: %v", err)
	}
	for i := 0; i < 5; i++ {
		*now = now.Add(time.Second)
		if code := api.StatusCode(tryWrongLogin(t, svc, "bob")); code != 401 {
			t.Fatalf("第 %d 次错误密码 = %d, want 401", i+1, code)
		}
	}
	*now = now.Add(time.Second)
	if code := api.StatusCode(tryCorrectLogin(t, svc, "bob", "pass123")); code != 429 {
		t.Fatalf("默认上限（5）后正确密码 = %d, want 429", code)
	}
}

// TestLoginThrottleClearOnSuccess 成功登录清零计数：锁定前登录成功，之后
// 需重新累计满上限才会再锁（未清零时 3+2 已超上限 4）。
func TestLoginThrottleClearOnSuccess(t *testing.T) {
	now, clock := newThrottleClock()
	svc, _ := newEngine(t, newDB(t), localiam.Config{
		LoginMaxFailures: 4, LoginFailWindow: 15 * time.Minute,
	}, localiam.WithClock(clock))
	if _, err := svc.Register(context.Background(), &api.RegisterRequest{Identifier: "carol", Password: "pass123"}); err != nil {
		t.Fatalf("register: %v", err)
	}
	for i := 0; i < 3; i++ {
		*now = now.Add(time.Second)
		if code := api.StatusCode(tryWrongLogin(t, svc, "carol")); code != 401 {
			t.Fatalf("第 %d 次错误密码 = %d, want 401", i+1, code)
		}
	}
	*now = now.Add(time.Second)
	if err := tryCorrectLogin(t, svc, "carol", "pass123"); err != nil {
		t.Fatalf("上限内成功登录: %v", err)
	}
	for i := 0; i < 2; i++ {
		*now = now.Add(time.Second)
		if code := api.StatusCode(tryWrongLogin(t, svc, "carol")); code != 401 {
			t.Fatalf("清零后第 %d 次错误密码 = %d, want 401", i+1, code)
		}
	}
	*now = now.Add(time.Second)
	if err := tryCorrectLogin(t, svc, "carol", "pass123"); err != nil {
		t.Fatalf("清零后 2 次失败未达上限，正确密码应成功: %v", err)
	}
}

// TestLoginThrottleWindowDecay 距上次失败超过窗口后计数归零。
func TestLoginThrottleWindowDecay(t *testing.T) {
	now, clock := newThrottleClock()
	svc, _ := newEngine(t, newDB(t), localiam.Config{
		LoginMaxFailures: 3, LoginFailWindow: 15 * time.Minute,
	}, localiam.WithClock(clock))
	if _, err := svc.Register(context.Background(), &api.RegisterRequest{Identifier: "dave", Password: "pass123"}); err != nil {
		t.Fatalf("register: %v", err)
	}
	for i := 0; i < 3; i++ {
		*now = now.Add(time.Second)
		if code := api.StatusCode(tryWrongLogin(t, svc, "dave")); code != 401 {
			t.Fatalf("第 %d 次错误密码 = %d, want 401", i+1, code)
		}
	}
	*now = now.Add(time.Second)
	if code := api.StatusCode(tryCorrectLogin(t, svc, "dave", "pass123")); code != 429 {
		t.Fatalf("锁定中 = %d, want 429", code)
	}
	*now = now.Add(15*time.Minute + time.Second)
	if err := tryCorrectLogin(t, svc, "dave", "pass123"); err != nil {
		t.Fatalf("窗口外计数衰减后正确密码应成功: %v", err)
	}
}

// TestLoginThrottleDisabled LoginMaxFailures<0 显式关闭：无论多少次失败不锁。
func TestLoginThrottleDisabled(t *testing.T) {
	now, clock := newThrottleClock()
	svc, _ := newEngine(t, newDB(t), localiam.Config{
		LoginMaxFailures: -1, LoginFailWindow: 15 * time.Minute,
	}, localiam.WithClock(clock))
	if _, err := svc.Register(context.Background(), &api.RegisterRequest{Identifier: "erin", Password: "pass123"}); err != nil {
		t.Fatalf("register: %v", err)
	}
	for i := 0; i < 10; i++ {
		*now = now.Add(time.Second)
		if code := api.StatusCode(tryWrongLogin(t, svc, "erin")); code != 401 {
			t.Fatalf("关闭节流后第 %d 次错误密码 = %d, want 401", i+1, code)
		}
	}
	*now = now.Add(time.Second)
	if err := tryCorrectLogin(t, svc, "erin", "pass123"); err != nil {
		t.Fatalf("关闭节流后正确密码应成功: %v", err)
	}
}

// TestLoginThrottleUnknownIdentifierNotRecorded 标识未命中的 401 不落失败行：
// 撒网式撞库既不触发锁定（每次都是新标识），也灌不进垃圾行。
func TestLoginThrottleUnknownIdentifierNotRecorded(t *testing.T) {
	now, clock := newThrottleClock()
	db := newDB(t)
	svc, _ := newEngine(t, db, localiam.Config{
		LoginMaxFailures: 3, LoginFailWindow: 15 * time.Minute,
	}, localiam.WithClock(clock))
	for i := 0; i < 5; i++ {
		*now = now.Add(time.Second)
		if code := api.StatusCode(tryWrongLogin(t, svc, "ghost")); code != 401 {
			t.Fatalf("未命中标识第 %d 次 = %d, want 401", i+1, code)
		}
	}
	var rows int64
	if err := db.Model(&localiam.LoginFailureModel{}).Count(&rows).Error; err != nil {
		t.Fatalf("count login failures: %v", err)
	}
	if rows != 0 {
		t.Fatalf("未命中标识不应落行，got %d 行", rows)
	}
}

// TestLoginThrottleCustomStoreOptOut 自备身份存储未实现 LoginThrottleStore
// 时节流整体降级（不配置默认 store 的宿主无感知）。
func TestLoginThrottleCustomStoreOptOut(t *testing.T) {
	now, clock := newThrottleClock()
	db := newDB(t)
	cfg, err := localiam.Config{LoginMaxFailures: 3, LoginFailWindow: 15 * time.Minute}.Normalize()
	if err != nil {
		t.Fatalf("normalize: %v", err)
	}
	// 只暴露 api.IdentityStore 的包装：类型断言探测不到 LoginThrottleStore。
	identities := struct{ api.IdentityStore }{localiam.NewGormIdentityStore(db)}
	issuer := localiam.NewOpaqueIssuer(localiam.NewGormSessionStore(db), cfg.TokenTTL, cfg.TokenSliding)
	svc, err := localiam.NewEngine(cfg, identities, issuer, localiam.WithClock(clock))
	if err != nil {
		t.Fatalf("new engine: %v", err)
	}
	if _, err := svc.Register(context.Background(), &api.RegisterRequest{Identifier: "frank", Password: "pass123"}); err != nil {
		t.Fatalf("register: %v", err)
	}
	for i := 0; i < 5; i++ {
		*now = now.Add(time.Second)
		if code := api.StatusCode(tryWrongLogin(t, svc, "frank")); code != 401 {
			t.Fatalf("降级后第 %d 次错误密码 = %d, want 401", i+1, code)
		}
	}
	*now = now.Add(time.Second)
	if err := tryCorrectLogin(t, svc, "frank", "pass123"); err != nil {
		t.Fatalf("降级后正确密码应成功: %v", err)
	}
}

// TestGormLoginFailureStoreWindow store 层窗口语义：窗口内累计、窗口外重置、
// 清零幂等、缺失计 0（不经 Engine，直查 sqlite）。
func TestGormLoginFailureStoreWindow(t *testing.T) {
	ctx := context.Background()
	db := newDB(t)
	s := localiam.NewGormIdentityStore(db)
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	win := 15 * time.Minute

	for i, off := range []time.Duration{0, time.Minute, 2 * time.Minute} {
		if err := s.RecordLoginFailure(ctx, "u1", t0.Add(off), win); err != nil {
			t.Fatalf("record #%d: %v", i+1, err)
		}
	}
	if n, err := s.CountLoginFailures(ctx, "u1", t0.Add(3*time.Minute), win); err != nil || n != 3 {
		t.Fatalf("窗口内计数 = %d, err=%v; want 3", n, err)
	}
	if n, err := s.CountLoginFailures(ctx, "u1", t0.Add(2*time.Minute).Add(win), win); err != nil || n != 0 {
		t.Fatalf("窗口外计数 = %d, err=%v; want 0", n, err)
	}
	if err := s.RecordLoginFailure(ctx, "u1", t0.Add(2*time.Minute).Add(win), win); err != nil {
		t.Fatalf("record after window: %v", err)
	}
	if n, err := s.CountLoginFailures(ctx, "u1", t0.Add(2*time.Minute).Add(win).Add(time.Second), win); err != nil || n != 1 {
		t.Fatalf("窗口外重置后计数 = %d, err=%v; want 1", n, err)
	}
	if err := s.ClearLoginFailures(ctx, "u1"); err != nil {
		t.Fatalf("clear: %v", err)
	}
	if err := s.ClearLoginFailures(ctx, "u1"); err != nil {
		t.Fatalf("clear 幂等: %v", err)
	}
	if n, err := s.CountLoginFailures(ctx, "u1", t0.Add(time.Hour), win); err != nil || n != 0 {
		t.Fatalf("清零后计数 = %d, err=%v; want 0", n, err)
	}
	if n, err := s.CountLoginFailures(ctx, "missing", t0, win); err != nil || n != 0 {
		t.Fatalf("缺失标识计数 = %d, err=%v; want 0", n, err)
	}
}
