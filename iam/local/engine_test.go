package local_test

import (
	"context"
	"testing"
	"time"

	"github.com/glebarez/sqlite"
	"gorm.io/gorm"

	api "code.zhenbei.tech/unilibs/iam/api"
	localiam "code.zhenbei.tech/unilibs/iam/local"
)

// 引擎全流程测试：sqlite 内存库 + 模块默认 GORM store（glebarez 纯 Go 驱动，
// 与 eas 域测试同款），即其他 Go 项目开箱接入的默认形态。

func newDB(t *testing.T) *gorm.DB {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	if err := db.AutoMigrate(&localiam.IdentityModel{}, &localiam.SessionModel{}, &localiam.RoleAssignmentModel{}, &localiam.LoginFailureModel{}); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return db
}

func newEngine(t *testing.T, db *gorm.DB, cfg localiam.Config, opts ...localiam.Option) (api.Service, *localiam.GormIdentityStore) {
	t.Helper()
	cfg, err := cfg.Normalize()
	if err != nil {
		t.Fatalf("normalize config: %v", err)
	}
	identities := localiam.NewGormIdentityStore(db)
	var issuer localiam.SessionIssuer
	if cfg.TokenMode == localiam.TokenModeJWT {
		issuer = localiam.NewJWTIssuer(cfg.JWTSecret, cfg.TokenTTL)
	} else {
		issuer = localiam.NewOpaqueIssuer(localiam.NewGormSessionStore(db), cfg.TokenTTL, cfg.TokenSliding)
	}
	engine, err := localiam.NewEngine(cfg, identities, issuer, opts...)
	if err != nil {
		t.Fatalf("new engine: %v", err)
	}
	return engine, identities
}

// ExchangeSession（外部身份兑换缝）：无密码签发会话——语义与 Login 一致
// （权限码随会话冻结、禁用 403），差异只在凭证来源；未命中 404（内部信任缝
// 无枚举泄露面，不同于 Login 的 401）。
func TestExchangeSession(t *testing.T) {
	ctx := context.Background()
	svc, store := newEngine(t, newDB(t), localiam.Config{TokenTTL: time.Hour})
	id, err := svc.Register(ctx, &api.RegisterRequest{
		Identifier: "openid-abc", Password: "pass123", DisplayName: "微信用户",
	})
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	sess, err := svc.ExchangeSession(ctx, "openid-abc")
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}
	if sess.Token == "" || sess.Principal == nil || sess.Principal.Identity.ID != id.ID {
		t.Fatalf("exchange session shape = %+v", sess)
	}
	p, err := svc.Verify(ctx, sess.Token)
	if err != nil || p.ID != id.ID {
		t.Fatalf("verify after exchange: p=%+v err=%v", p, err)
	}
	if _, err := svc.ExchangeSession(ctx, "no-such-openid"); api.StatusCode(err) != 404 {
		t.Fatalf("exchange unknown = %v, want 404", err)
	}
	if _, err := svc.ExchangeSession(ctx, ""); api.StatusCode(err) != 400 {
		t.Fatalf("exchange empty = %v, want 400", err)
	}
	if err := store.Update(ctx, id.ID, map[string]any{"status": "disabled"}); err != nil {
		t.Fatalf("disable: %v", err)
	}
	if _, err := svc.ExchangeSession(ctx, "openid-abc"); api.StatusCode(err) != 403 {
		t.Fatalf("exchange disabled = %v, want 403", err)
	}
}

// EnsureIdentity（外部身份静默建档信任缝）：get-or-create——同 identifier 幂等
// 同 ID；命中仅回填空缺（非空不覆盖、Attributes 键级只补缺失键）；未命中以空
// 口令摘要创建（Login 恒 401，ExchangeSession 正常）；并发撞唯一键重取收敛。
func TestEnsureIdentity(t *testing.T) {
	ctx := context.Background()
	svc, store := newEngine(t, newDB(t), localiam.Config{TokenTTL: time.Hour})

	// ① 未命中 → 创建；同 identifier 二次调用同 ID（幂等）。
	first, err := svc.EnsureIdentity(ctx, &api.EnsureIdentityRequest{
		Identifier: "openid-abc", DisplayName: "微信用户", Avatar: "http://a/1.png",
		Attributes: map[string]any{"union_id": "u-1"},
	})
	if err != nil {
		t.Fatalf("ensure create: %v", err)
	}
	if len(first.ID) != 36 || first.Status != api.StatusNormal {
		t.Fatalf("created identity = %+v", first)
	}
	second, err := svc.EnsureIdentity(ctx, &api.EnsureIdentityRequest{
		Identifier: "openid-abc", DisplayName: "另一个名字", Avatar: "http://a/2.png",
		Attributes: map[string]any{"union_id": "u-other", "nickname": "昵称"},
	})
	if err != nil {
		t.Fatalf("ensure again: %v", err)
	}
	if second.ID != first.ID {
		t.Fatalf("second ensure id = %q, want %q", second.ID, first.ID)
	}
	// ② 命中且既有值非空 → 不被覆盖；Attributes 键级只补缺失键。
	if second.DisplayName != "微信用户" || second.Avatar != "http://a/1.png" {
		t.Fatalf("existing fields overwritten: %+v", second)
	}
	if second.Attributes["union_id"] != "u-1" {
		t.Fatalf("existing attribute overwritten: %v", second.Attributes)
	}
	if second.Attributes["nickname"] != "昵称" {
		t.Fatalf("missing attribute not backfilled: %v", second.Attributes)
	}

	// ③ 命中且既有值为空 → 回填 display_name/avatar。
	blank, err := svc.EnsureIdentity(ctx, &api.EnsureIdentityRequest{Identifier: "openid-blank"})
	if err != nil {
		t.Fatalf("ensure blank: %v", err)
	}
	if blank.DisplayName != "" || blank.Avatar != "" {
		t.Fatalf("blank identity = %+v", blank)
	}
	filled, err := svc.EnsureIdentity(ctx, &api.EnsureIdentityRequest{
		Identifier: "openid-blank", DisplayName: "回填名", Avatar: "http://a/fill.png",
	})
	if err != nil {
		t.Fatalf("ensure backfill: %v", err)
	}
	if filled.ID != blank.ID || filled.DisplayName != "回填名" || filled.Avatar != "http://a/fill.png" {
		t.Fatalf("backfilled identity = %+v, want same id %q with filled fields", filled, blank.ID)
	}

	// ④ 新建身份无口令：Login 对任意密码恒 401（bcrypt 对空摘要必败），
	// ExchangeSession 信任缝正常换会话。
	if _, err := svc.Login(ctx, &api.LoginRequest{Identifier: "openid-abc", Password: "whatever1"}); statusCodes(err) != 401 {
		t.Fatalf("login on ensured identity = %v, want 401", err)
	}
	if _, err := svc.Login(ctx, &api.LoginRequest{Identifier: "openid-abc", Password: ""}); statusCodes(err) != 401 {
		t.Fatalf("login empty password = %v, want 401", err)
	}
	rec, err := store.Get(ctx, first.ID)
	if err != nil || rec.PasswordHash != "" {
		t.Fatalf("ensured record password hash = %q err=%v, want empty", rec.PasswordHash, err)
	}
	sess, err := svc.ExchangeSession(ctx, "openid-abc")
	if err != nil || sess.Principal == nil || sess.Principal.Identity.ID != first.ID {
		t.Fatalf("exchange after ensure = %+v err=%v", sess, err)
	}

	// ⑤ 空 identifier → 400。
	if _, err := svc.EnsureIdentity(ctx, &api.EnsureIdentityRequest{}); statusCodes(err) != 400 {
		t.Fatalf("ensure empty identifier = %v, want 400", err)
	}
}

// ⑥ 并发建档：两 goroutine 同 identifier 并发 EnsureIdentity → 收敛同一 ID、
// 仅一行。:memory: 钉单连接（glebarez 各连接私有内存库），竞态在应用层交错
// （先都 miss、后争 Create），单连接不改变该竞态成立。
func TestEnsureIdentityConcurrent(t *testing.T) {
	ctx := context.Background()
	db := newDB(t)
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatalf("raw db: %v", err)
	}
	sqlDB.SetMaxOpenConns(1)
	svc, _ := newEngine(t, db, localiam.Config{})

	const n = 8
	start := make(chan struct{})
	ids := make(chan string, n)
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		go func() {
			<-start
			id, err := svc.EnsureIdentity(ctx, &api.EnsureIdentityRequest{
				Identifier: "openid-race", DisplayName: "并发用户",
			})
			if err != nil {
				errs <- err
				return
			}
			ids <- id.ID
		}()
	}
	close(start)
	got := map[string]int{}
	for i := 0; i < n; i++ {
		select {
		case err := <-errs:
			t.Fatalf("concurrent ensure = %v, want all succeed (conflict retries)", err)
		case id := <-ids:
			got[id]++
		}
	}
	if len(got) != 1 {
		t.Fatalf("distinct ids = %v, want exactly one", got)
	}
	cnt, err := svc.Count(ctx)
	if err != nil || cnt != 1 {
		t.Fatalf("count = %d err=%v, want 1 row", cnt, err)
	}
}

// conflictOnceStore 首次 Create 注入 ErrConflict（模拟并发建档的输家），其余透传。
type conflictOnceStore struct {
	*localiam.GormIdentityStore
	conflict bool
}

func (s *conflictOnceStore) Create(ctx context.Context, rec *api.Record) error {
	if s.conflict {
		s.conflict = false
		return api.ErrConflict
	}
	return s.GormIdentityStore.Create(ctx, rec)
}

// 冲突重取路径的确定性验证：Create 必撞 ErrConflict → 重取一次转回填路径，
// 返回既有 ID 且非空字段不被覆盖（并发用例只保证收敛，此例锁定分支本身）。
func TestEnsureIdentityConflictRefetch(t *testing.T) {
	ctx := context.Background()
	db := newDB(t)
	base := localiam.NewGormIdentityStore(db)
	winner := &api.Record{Identity: api.Identity{
		ID: api.NewUUID(), Identifier: "openid-crash", DisplayName: "先行者", Status: api.StatusNormal,
	}}
	if err := base.Create(ctx, winner); err != nil {
		t.Fatalf("seed winner: %v", err)
	}
	cfg, err := localiam.Config{}.Normalize()
	if err != nil {
		t.Fatalf("normalize: %v", err)
	}
	engine, err := localiam.NewEngine(cfg, &conflictOnceStore{GormIdentityStore: base, conflict: true},
		localiam.NewOpaqueIssuer(localiam.NewGormSessionStore(db), cfg.TokenTTL, cfg.TokenSliding))
	if err != nil {
		t.Fatalf("new engine: %v", err)
	}
	got, err := engine.EnsureIdentity(ctx, &api.EnsureIdentityRequest{
		Identifier: "openid-crash", DisplayName: "后来者", Avatar: "http://a/late.png",
	})
	if err != nil {
		t.Fatalf("ensure after conflict: %v", err)
	}
	if got.ID != winner.ID || got.DisplayName != "先行者" {
		t.Fatalf("got = %+v, want winner %q kept name 先行者", got, winner.ID)
	}
	if got.Avatar != "http://a/late.png" {
		t.Fatalf("avatar not backfilled on refetch path: %+v", got)
	}
}

func statusCodes(err error) int {
	if err == nil {
		return 0
	}
	return api.StatusCode(err)
}

func TestRegisterLoginVerifyLogout(t *testing.T) {
	ctx := context.Background()
	svc, _ := newEngine(t, newDB(t), localiam.Config{})

	id, err := svc.Register(ctx, &api.RegisterRequest{
		Identifier: "13800138000", Password: "secret6", DisplayName: "张三", Phone: "13800138000",
	})
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	if len(id.ID) != 36 || id.Status != api.StatusNormal {
		t.Fatalf("identity = %+v", id)
	}

	// 未命中与密码错误同为 401，不泄露账号存在性。
	if _, err := svc.Login(ctx, &api.LoginRequest{Identifier: "13900139000", Password: "secret6"}); statusCodes(err) != 401 {
		t.Fatalf("unknown identifier = %v, want 401", err)
	}
	if _, err := svc.Login(ctx, &api.LoginRequest{Identifier: "13800138000", Password: "wrong!"}); statusCodes(err) != 401 {
		t.Fatalf("wrong password = %v, want 401", err)
	}

	sess, err := svc.Login(ctx, &api.LoginRequest{Identifier: "13800138000", Password: "secret6"})
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	if sess.Token == "" || !sess.ExpiresAt.After(time.Now()) {
		t.Fatalf("session = %+v", sess)
	}
	if sess.Principal.PermissionCodes == nil {
		t.Fatalf("permission codes must be non-nil (frozen at login)")
	}

	p, err := svc.Verify(ctx, sess.Token)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if p.ID != id.ID || p.SessionID == "" {
		t.Fatalf("principal = %+v", p)
	}

	if err := svc.Logout(ctx, sess.Token); err != nil {
		t.Fatalf("logout: %v", err)
	}
	if _, err := svc.Verify(ctx, sess.Token); statusCodes(err) != 401 {
		t.Fatalf("verify after logout = %v, want 401", err)
	}
	// 登出后可重新登录（幂等登出，不影响凭证）。
	if _, err := svc.Login(ctx, &api.LoginRequest{Identifier: "13800138000", Password: "secret6"}); err != nil {
		t.Fatalf("re-login: %v", err)
	}
	// 未知令牌登出同样幂等。
	if err := svc.Logout(ctx, "no-such-token"); err != nil {
		t.Fatalf("logout unknown token: %v", err)
	}
}

func TestRegisterValidation(t *testing.T) {
	ctx := context.Background()
	svc, _ := newEngine(t, newDB(t), localiam.Config{})

	if _, err := svc.Register(ctx, &api.RegisterRequest{Identifier: "", Password: "secret6"}); statusCodes(err) != 400 {
		t.Fatalf("empty identifier = %v, want 400", err)
	}
	if _, err := svc.Register(ctx, &api.RegisterRequest{Identifier: "a", Password: "123"}); statusCodes(err) != 400 {
		t.Fatalf("short password = %v, want 400", err)
	}
	if _, err := svc.Register(ctx, &api.RegisterRequest{Identifier: "13800138000", Password: "secret6"}); err != nil {
		t.Fatalf("first register: %v", err)
	}
	if _, err := svc.Register(ctx, &api.RegisterRequest{Identifier: "13800138000", Password: "secret6"}); statusCodes(err) != 409 {
		t.Fatalf("duplicate register = %v, want 409", err)
	}
}

func TestDisabledIdentity(t *testing.T) {
	ctx := context.Background()
	svc, store := newEngine(t, newDB(t), localiam.Config{})
	id, err := svc.Register(ctx, &api.RegisterRequest{Identifier: "13800138000", Password: "secret6"})
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	// 停用即拒绝新登录。
	if err := store.Update(ctx, id.ID, map[string]any{"status": "disabled"}); err != nil {
		t.Fatalf("disable: %v", err)
	}
	if _, err := svc.Login(ctx, &api.LoginRequest{Identifier: "13800138000", Password: "secret6"}); statusCodes(err) != 403 {
		t.Fatalf("disabled login = %v, want 403", err)
	}
	// 已签发的会话同样在验签时被身份状态拦下（停用即强制下线）。
	if err := store.Update(ctx, id.ID, map[string]any{"status": "normal"}); err != nil {
		t.Fatalf("re-enable: %v", err)
	}
	sess, err := svc.Login(ctx, &api.LoginRequest{Identifier: "13800138000", Password: "secret6"})
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	if err := store.Update(ctx, id.ID, map[string]any{"status": "disabled"}); err != nil {
		t.Fatalf("disable again: %v", err)
	}
	if _, err := svc.Verify(ctx, sess.Token); statusCodes(err) != 403 {
		t.Fatalf("verify with disabled identity = %v, want 403", err)
	}
}

func TestPasswordOps(t *testing.T) {
	ctx := context.Background()
	svc, _ := newEngine(t, newDB(t), localiam.Config{})
	id, err := svc.Register(ctx, &api.RegisterRequest{Identifier: "13800138000", Password: "old-pass"})
	if err != nil {
		t.Fatalf("register: %v", err)
	}

	if err := svc.ChangePassword(ctx, id.ID, &api.ChangePasswordRequest{OldPassword: "wrong!", NewPassword: "new-pass1"}); statusCodes(err) != 401 {
		t.Fatalf("change with wrong old = %v, want 401", err)
	}
	if err := svc.ChangePassword(ctx, id.ID, &api.ChangePasswordRequest{OldPassword: "old-pass", NewPassword: "new-pass1"}); err != nil {
		t.Fatalf("change: %v", err)
	}
	if _, err := svc.Login(ctx, &api.LoginRequest{Identifier: "13800138000", Password: "new-pass1"}); err != nil {
		t.Fatalf("login with new password: %v", err)
	}

	if err := svc.ResetPassword(ctx, id.ID, "short"); statusCodes(err) != 400 {
		t.Fatalf("reset short = %v, want 400", err)
	}
	if err := svc.ResetPassword(ctx, id.ID, "admin-set"); err != nil {
		t.Fatalf("reset: %v", err)
	}
	if _, err := svc.Login(ctx, &api.LoginRequest{Identifier: "13800138000", Password: "admin-set"}); err != nil {
		t.Fatalf("login after reset: %v", err)
	}
}

func TestUpdateProfileMergesAttributes(t *testing.T) {
	ctx := context.Background()
	svc, _ := newEngine(t, newDB(t), localiam.Config{})
	id, err := svc.Register(ctx, &api.RegisterRequest{
		Identifier: "13800138000", Password: "secret6",
		Attributes: map[string]any{"phone_code": "+86", "keep": "v1"},
	})
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	name := "新名字"
	out, err := svc.UpdateProfile(ctx, id.ID, &api.UpdateProfileRequest{
		DisplayName: &name,
		Attributes:  map[string]any{"nickname": "阿三"},
	})
	if err != nil {
		t.Fatalf("update: %v", err)
	}
	if out.DisplayName != "新名字" {
		t.Fatalf("display_name = %q", out.DisplayName)
	}
	if out.Attributes["nickname"] != "阿三" || out.Attributes["keep"] != "v1" {
		t.Fatalf("attributes merge broken: %v", out.Attributes)
	}
	if out.Attributes["phone_code"] != "+86" {
		t.Fatalf("phone_code lost: %v", out.Attributes)
	}
}

func TestPermissionResolution(t *testing.T) {
	ctx := context.Background()
	db := newDB(t)
	registry := api.NewPermissionRegistry()
	registry.RegisterRole("teacher", "quiz:write", "course:write")
	registry.RegisterRole("finance", "order:read")
	resolver := func(_ context.Context, rec *api.Record) ([]string, error) {
		return []string{"dyn:code", "course:write"}, nil // 与角色码重叠，验证去重
	}
	svc, _ := newEngine(t, db, localiam.Config{},
		localiam.WithRoles(localiam.NewGormRoleStore(db)),
		localiam.WithRegistry(registry),
		localiam.WithResolver(resolver),
	)
	id, err := svc.Register(ctx, &api.RegisterRequest{Identifier: "13800138000", Password: "secret6"})
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	// 未授权角色：只有 resolver 的码。
	sess, err := svc.Login(ctx, &api.LoginRequest{Identifier: "13800138000", Password: "secret6"})
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	if len(sess.Principal.PermissionCodes) != 2 {
		t.Fatalf("codes = %v, want [course:write dyn:code]", sess.Principal.PermissionCodes)
	}

	// 授权 teacher：静态映射 + resolver 并集去重。
	roles := localiam.NewGormRoleStore(db)
	if err := roles.SetRoleNames(ctx, id.ID, []string{"teacher"}); err != nil {
		t.Fatalf("set roles: %v", err)
	}
	sess, err = svc.Login(ctx, &api.LoginRequest{Identifier: "13800138000", Password: "secret6"})
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	got := sess.Principal.PermissionCodes
	want := []string{"course:write", "dyn:code", "quiz:write"}
	if len(got) != len(want) {
		t.Fatalf("codes = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("codes = %v, want %v", got, want)
		}
	}

	// 权限码在登录时冻结：改授权不影响已签发会话，重新登录生效。
	if err := roles.SetRoleNames(ctx, id.ID, nil); err != nil {
		t.Fatalf("clear roles: %v", err)
	}
	p, err := svc.Verify(ctx, sess.Token)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if len(p.PermissionCodes) != 3 {
		t.Fatalf("frozen codes = %v, want the 3 frozen codes", p.PermissionCodes)
	}
	sess, err = svc.Login(ctx, &api.LoginRequest{Identifier: "13800138000", Password: "secret6"})
	if err != nil {
		t.Fatalf("re-login: %v", err)
	}
	if len(sess.Principal.PermissionCodes) != 2 {
		t.Fatalf("re-resolved codes = %v, want resolver-only 2 codes", sess.Principal.PermissionCodes)
	}
}

// 角色方法走 api.Service 面（此前 SetRoleNames 全仓零生产调用，机制"建好没
// 通电"）：AssignRoles 整体替换 → Login 冻结码 → 改授权 → opaque 旧会话码
// 不变、新会话取新码（快照语义与 TestPermissionResolution 一致，驱动方改为
// Service 契约）。
func TestAssignRolesServiceSurface(t *testing.T) {
	ctx := context.Background()
	db := newDB(t)
	registry := api.NewPermissionRegistry()
	registry.RegisterRole("teacher", "quiz:write", "course:write")
	registry.RegisterRole("finance", "order:read")
	svc, _ := newEngine(t, db, localiam.Config{},
		localiam.WithRoles(localiam.NewGormRoleStore(db)),
		localiam.WithRegistry(registry),
	)
	id, err := svc.Register(ctx, &api.RegisterRequest{Identifier: "13600136000", Password: "secret6"})
	if err != nil {
		t.Fatalf("register: %v", err)
	}

	// 未授权：登录码集为空；ListRoleNames 空。
	sess, err := svc.Login(ctx, &api.LoginRequest{Identifier: "13600136000", Password: "secret6"})
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	if len(sess.Principal.PermissionCodes) != 0 {
		t.Fatalf("codes = %v, want empty", sess.Principal.PermissionCodes)
	}

	// 授权 teacher：登录冻结 [course:write quiz:write]。
	if err := svc.AssignRoles(ctx, id.ID, []string{"teacher"}); err != nil {
		t.Fatalf("assign roles: %v", err)
	}
	names, err := svc.ListRoleNames(ctx, id.ID)
	if err != nil || len(names) != 1 || names[0] != "teacher" {
		t.Fatalf("roles = %v err=%v, want [teacher]", names, err)
	}
	sess, err = svc.Login(ctx, &api.LoginRequest{Identifier: "13600136000", Password: "secret6"})
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	if got := sess.Principal.PermissionCodes; len(got) != 2 || got[0] != "course:write" || got[1] != "quiz:write" {
		t.Fatalf("codes = %v, want [course:write quiz:write]", got)
	}

	// 改授权（整体替换 finance+teacher）：opaque 旧会话码不变，新会话取新码。
	if err := svc.AssignRoles(ctx, id.ID, []string{"finance", "teacher"}); err != nil {
		t.Fatalf("reassign roles: %v", err)
	}
	p, err := svc.Verify(ctx, sess.Token)
	if err != nil {
		t.Fatalf("verify old session: %v", err)
	}
	if got := p.PermissionCodes; len(got) != 2 || got[0] != "course:write" || got[1] != "quiz:write" {
		t.Fatalf("frozen codes = %v, want unchanged [course:write quiz:write]", got)
	}
	names, _ = svc.ListRoleNames(ctx, id.ID)
	if len(names) != 2 || names[0] != "finance" || names[1] != "teacher" {
		t.Fatalf("roles after reassign = %v, want [finance teacher]", names)
	}
	sess, err = svc.Login(ctx, &api.LoginRequest{Identifier: "13600136000", Password: "secret6"})
	if err != nil {
		t.Fatalf("re-login: %v", err)
	}
	if got := sess.Principal.PermissionCodes; len(got) != 3 || got[0] != "course:write" || got[1] != "order:read" || got[2] != "quiz:write" {
		t.Fatalf("new codes = %v, want [course:write order:read quiz:write]", got)
	}

	// 传空即清空（整体替换语义）。
	if err := svc.AssignRoles(ctx, id.ID, nil); err != nil {
		t.Fatalf("clear roles: %v", err)
	}
	names, _ = svc.ListRoleNames(ctx, id.ID)
	if len(names) != 0 {
		t.Fatalf("roles after clear = %v, want empty", names)
	}
}

// VerifyMFA 本地模式暂未实现（local TOTP 进 roadmap）→ 501。
func TestVerifyMFANotImplemented(t *testing.T) {
	svc, _ := newEngine(t, newDB(t), localiam.Config{})
	if _, err := svc.VerifyMFA(context.Background(), "tok", "123456"); statusCodes(err) != 501 {
		t.Fatalf("local VerifyMFA = %v, want 501", err)
	}
}

// SelectTenant 本地模式暂未实现（多企业歧义依赖多标识模型，进 roadmap）→ 501。
func TestSelectTenantNotImplemented(t *testing.T) {
	svc, _ := newEngine(t, newDB(t), localiam.Config{})
	if _, err := svc.SelectTenant(context.Background(), &api.SelectTenantRequest{TenantCode: "example"}); statusCodes(err) != 501 {
		t.Fatalf("local SelectTenant = %v, want 501", err)
	}
}

func TestExpiredOpaqueSession(t *testing.T) {
	ctx := context.Background()
	svc, _ := newEngine(t, newDB(t), localiam.Config{TokenTTL: 5 * time.Millisecond})
	if _, err := svc.Register(ctx, &api.RegisterRequest{Identifier: "13800138000", Password: "secret6"}); err != nil {
		t.Fatalf("register: %v", err)
	}
	sess, err := svc.Login(ctx, &api.LoginRequest{Identifier: "13800138000", Password: "secret6"})
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	time.Sleep(20 * time.Millisecond)
	if _, err := svc.Verify(ctx, sess.Token); statusCodes(err) != 401 {
		t.Fatalf("verify expired = %v, want 401", err)
	}
	// 过期会话已惰性删除：重新登录拿到新会话。
	if _, err := svc.Login(ctx, &api.LoginRequest{Identifier: "13800138000", Password: "secret6"}); err != nil {
		t.Fatalf("re-login after expiry: %v", err)
	}
}

func TestJWTMode(t *testing.T) {
	ctx := context.Background()
	svc, _ := newEngine(t, newDB(t), localiam.Config{TokenMode: localiam.TokenModeJWT, JWTSecret: "test-secret"})
	if _, err := svc.Register(ctx, &api.RegisterRequest{Identifier: "13800138000", Password: "secret6"}); err != nil {
		t.Fatalf("register: %v", err)
	}
	sess, err := svc.Login(ctx, &api.LoginRequest{Identifier: "13800138000", Password: "secret6"})
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	p, err := svc.Verify(ctx, sess.Token)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if p.SessionID != "" {
		t.Fatalf("jwt principal session id must be empty: %q", p.SessionID)
	}
	// jwt 模式无吊销能力：Logout no-op，验签仍通过。
	if err := svc.Logout(ctx, sess.Token); err != nil {
		t.Fatalf("jwt logout: %v", err)
	}
	if _, err := svc.Verify(ctx, sess.Token); err != nil {
		t.Fatalf("verify after jwt logout: %v", err)
	}
	// 换密钥后旧令牌失效（密钥轮换是 jwt 模式唯一的“吊销”手段）。
	svc2, _ := newEngine(t, newDB(t), localiam.Config{TokenMode: localiam.TokenModeJWT, JWTSecret: "another"})
	if _, err := svc2.Verify(ctx, sess.Token); statusCodes(err) != 401 {
		t.Fatalf("verify with other secret = %v, want 401", err)
	}
}
