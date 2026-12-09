package local_test

// EIAM 批次三（多标识，DESIGN-EIAM §2.5/§4.3）测试：两级键解析（主标识列
// 第一级/标识表第二级 phone > email > 其余按注册序）、两键空间双向查重、
// phone 单向联动、Register/EnsureMember 同批挂载、未装配 501，以及租户门/
// 兑换缝/租户选择缝对第二级键的全链路一致性。

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/glebarez/sqlite"
	"gorm.io/gorm"

	api "code.zhenbei.tech/unilibs/iam/api"
	localiam "code.zhenbei.tech/unilibs/iam/local"
)

// newIdentDB 在既有四表之外补 iam_identifiers（sqlite 经 AutoMigrate）。
func newIdentDB(t *testing.T) *gorm.DB {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	if err := db.AutoMigrate(&localiam.IdentityModel{}, &localiam.SessionModel{}, &localiam.RoleAssignmentModel{},
		&localiam.LoginFailureModel{}, &localiam.IdentifierModel{}); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return db
}

// newIdentEngine 构造只装配多标识目录的引擎（无租户）。
func newIdentEngine(t *testing.T, cfg localiam.Config) (api.Service, *localiam.GormIdentityStore, *gorm.DB) {
	t.Helper()
	db := newIdentDB(t)
	svc, store := newEngine(t, db, cfg,
		localiam.WithIdentifiers(localiam.NewGormIdentifierStore(db)))
	return svc, store, db
}

// newIdentFullEngine 构造租户三件套 + 多标识目录的引擎（员工全链路）。
func newIdentFullEngine(t *testing.T, cfg localiam.Config) (api.Service, *localiam.GormIdentityStore, *gorm.DB) {
	t.Helper()
	db := newIdentDB(t)
	if err := db.AutoMigrate(&localiam.TenantModel{}, &localiam.MemberModel{}, &localiam.PendingTokenModel{}); err != nil {
		t.Fatalf("migrate eiam tables: %v", err)
	}
	svc, store := newEngine(t, db, cfg,
		localiam.WithTenants(localiam.NewGormTenantStore(db), localiam.NewGormMemberStore(db),
			localiam.NewGormPendingTokenStore(db)),
		localiam.WithIdentifiers(localiam.NewGormIdentifierStore(db)))
	return svc, store, db
}

// TestIdentifierStorePriority 存储层优先级解析：phone > email > 其余按注册序
// （created_at 相同精度的极端情况用手工行固定顺序，避免时钟并列）。
func TestIdentifierStorePriority(t *testing.T) {
	ctx := context.Background()
	db := newIdentDB(t)
	st := localiam.NewGormIdentifierStore(db)

	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	rows := []localiam.IdentifierModel{
		{ID: "i-custom-a", IdentityID: "idA", Type: "wechat_openid:wx1", Value: "shared", CreatedAt: base},
		{ID: "i-custom-b", IdentityID: "idB", Type: "dingtalk", Value: "shared", CreatedAt: base.Add(time.Hour)},
		{ID: "i-email", IdentityID: "idB", Type: api.IdentifierTypeEmail, Value: "shared", CreatedAt: base.Add(2 * time.Hour)},
		{ID: "i-phone", IdentityID: "idA", Type: api.IdentifierTypePhone, Value: "shared", CreatedAt: base.Add(3 * time.Hour)},
	}
	for i := range rows {
		if err := db.Create(&rows[i]).Error; err != nil {
			t.Fatalf("seed row %d: %v", i, err)
		}
	}

	// 空 idType：phone 最晚注册仍最高优先。
	got, err := st.Resolve(ctx, "", "shared")
	if err != nil || got != "idA" {
		t.Fatalf("resolve priority = %q, %v; want idA (phone wins)", got, err)
	}
	// 精确类型可指名命中。
	if got, _ = st.Resolve(ctx, api.IdentifierTypeEmail, "shared"); got != "idB" {
		t.Fatalf("resolve email = %q, want idB", got)
	}
	// phone 精确未命中 → 404，不回退其他类型。
	if _, err := st.Resolve(ctx, api.IdentifierTypePhone, "missing"); !errors.Is(err, api.ErrNotFound) {
		t.Fatalf("resolve phone missing = %v, want ErrNotFound", err)
	}
}

// TestIdentifierStorePriorityCustomOrder phone/email 都缺席时其余按注册序：
// 最早 created_at 的 custom 行胜出。
func TestIdentifierStorePriorityCustomOrder(t *testing.T) {
	ctx := context.Background()
	db := newIdentDB(t)
	st := localiam.NewGormIdentifierStore(db)
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	rows := []localiam.IdentifierModel{
		{ID: "i-late", IdentityID: "idB", Type: "github", Value: "v", CreatedAt: base.Add(time.Hour)},
		{ID: "i-early", IdentityID: "idA", Type: "wechat_openid:wx1", Value: "v", CreatedAt: base},
	}
	for i := range rows {
		if err := db.Create(&rows[i]).Error; err != nil {
			t.Fatalf("seed row %d: %v", i, err)
		}
	}
	got, err := st.Resolve(ctx, "", "v")
	if err != nil || got != "idA" {
		t.Fatalf("resolve custom order = %q, %v; want idA (earliest)", got, err)
	}
	if _, err := st.Resolve(ctx, "", ""); !errors.Is(err, api.ErrBadRequest) {
		t.Fatalf("resolve empty value = %v, want ErrBadRequest", err)
	}
}

// TestLoginBySecondaryIdentifier 引擎两级解析：主标识列第一级（未改），
// 标识表第二级（email/自定义类型）可登录；两级皆 miss → 401 不泄露存在性。
func TestLoginBySecondaryIdentifier(t *testing.T) {
	ctx := context.Background()
	svc, _, _ := newIdentEngine(t, localiam.Config{TokenTTL: time.Hour})

	if _, err := svc.Register(ctx, &api.RegisterRequest{Identifier: "alice", Password: "pass123"}); err != nil {
		t.Fatalf("register: %v", err)
	}
	e := svc.(api.EIAMService)
	if err := e.LinkIdentifier(ctx, mustID(t, svc, ctx, "alice"), api.Identifier{Type: api.IdentifierTypeEmail, Value: "alice@corp.example"}); err != nil {
		t.Fatalf("link email: %v", err)
	}
	if err := e.LinkIdentifier(ctx, mustID(t, svc, ctx, "alice"), api.Identifier{Type: "wechat_openid:wx1", Value: "oX-123"}); err != nil {
		t.Fatalf("link wechat: %v", err)
	}

	for _, key := range []string{"alice", "alice@corp.example", "oX-123"} {
		sess, err := svc.Login(ctx, &api.LoginRequest{Identifier: key, Password: "pass123"})
		if err != nil {
			t.Fatalf("login by %s: %v", key, err)
		}
		if sess.Principal.Identifier != "alice" {
			t.Fatalf("login by %s → principal = %+v, want alice", key, sess.Principal)
		}
	}
	// 错误密码（第二级键）→ 401；未知键 → 401（同码不泄露）。
	if _, err := svc.Login(ctx, &api.LoginRequest{Identifier: "alice@corp.example", Password: "wrong!!"}); statusCodes(err) != 401 {
		t.Fatalf("login wrong password = %v, want 401", err)
	}
	if _, err := svc.Login(ctx, &api.LoginRequest{Identifier: "nobody@corp.example", Password: "pass123"}); statusCodes(err) != 401 {
		t.Fatalf("login unknown = %v, want 401", err)
	}
}

// TestPrimaryIdentifierWinsAmbiguity 数据被外部写坏（同值两键空间指向不同身份，
// 正常写入路径的 Link 双向查重会拒绝制造）→ 主标识列胜出，解析结果确定。
func TestPrimaryIdentifierWinsAmbiguity(t *testing.T) {
	ctx := context.Background()
	svc, _, db := newIdentEngine(t, localiam.Config{TokenTTL: time.Hour})

	// bob 的主标识列就是 13800138000。
	if _, err := svc.Register(ctx, &api.RegisterRequest{Identifier: "13800138000", Password: "bobpass1"}); err != nil {
		t.Fatalf("register bob: %v", err)
	}
	// alice 以 13800138000 为主标识、口令不同。
	if _, err := svc.Register(ctx, &api.RegisterRequest{Identifier: "alice", Password: "alicepw1"}); err != nil {
		t.Fatalf("register alice: %v", err)
	}
	// 外部直写标识表制造跨键歧义（绕过 Link 查重）。
	if err := db.Create(&localiam.IdentifierModel{ID: "i-raw", IdentityID: mustID(t, svc, ctx, "alice"),
		Type: api.IdentifierTypePhone, Value: "13800138000", CreatedAt: time.Now().UTC()}).Error; err != nil {
		t.Fatalf("seed corrupted row: %v", err)
	}

	sess, err := svc.Login(ctx, &api.LoginRequest{Identifier: "13800138000", Password: "bobpass1"})
	if err != nil {
		t.Fatalf("login ambiguous key: %v", err)
	}
	if sess.Principal.Identifier != "13800138000" {
		t.Fatalf("ambiguous key resolved to %+v, want primary-column identity", sess.Principal)
	}
}

// TestRegisterWithIdentifiers Register 同批挂多标识；登录键 = 主标识 + 每条
// 扩展标识；ListIdentifiers 平铺（不含主标识列）。
func TestRegisterWithIdentifiers(t *testing.T) {
	ctx := context.Background()
	svc, _, _ := newIdentEngine(t, localiam.Config{TokenTTL: time.Hour})

	id, err := svc.Register(ctx, &api.RegisterRequest{
		Identifier: "carol", Password: "pass123", DisplayName: "Carol",
		Identifiers: []api.Identifier{
			{Type: api.IdentifierTypePhone, Value: "13900139000"},
			{Type: api.IdentifierTypeEmail, Value: "carol@corp.example"},
			{Type: "wechat_unionid", Value: "union-9"},
		},
	})
	if err != nil {
		t.Fatalf("register with identifiers: %v", err)
	}
	e := svc.(api.EIAMService)
	list, err := e.ListIdentifiers(ctx, id.ID)
	if err != nil {
		t.Fatalf("list identifiers: %v", err)
	}
	if len(list) != 3 {
		t.Fatalf("identifiers = %+v, want 3", list)
	}

	for _, key := range []string{"carol", "13900139000", "carol@corp.example", "union-9"} {
		if _, err := svc.Login(ctx, &api.LoginRequest{Identifier: key, Password: "pass123"}); err != nil {
			t.Fatalf("login by %s: %v", key, err)
		}
	}
}

// TestRegisterIdentifierConflicts 预检两键空间：phone/email 被标识表占用、
// phone 被他人主标识列占用 → 409；自身主标识等于 phone 值不冲突（同身份）。
func TestRegisterIdentifierConflicts(t *testing.T) {
	ctx := context.Background()
	svc, _, _ := newIdentEngine(t, localiam.Config{TokenTTL: time.Hour})
	e := svc.(api.EIAMService)

	if _, err := svc.Register(ctx, &api.RegisterRequest{Identifier: "dave", Password: "pass123"}); err != nil {
		t.Fatalf("register dave: %v", err)
	}
	if err := e.LinkIdentifier(ctx, mustID(t, svc, ctx, "dave"),
		api.Identifier{Type: api.IdentifierTypePhone, Value: "13700137000"}); err != nil {
		t.Fatalf("link dave phone: %v", err)
	}
	if _, err := svc.Register(ctx, &api.RegisterRequest{Identifier: "erin", Password: "pass123"}); err != nil {
		t.Fatalf("register erin: %v", err)
	}

	cases := []struct {
		name string
		req  api.RegisterRequest
	}{
		{"phone-in-identifier-table", api.RegisterRequest{Identifier: "x1", Password: "pass123",
			Identifiers: []api.Identifier{{Type: api.IdentifierTypePhone, Value: "13700137000"}}}},
		{"email-in-identifier-table", api.RegisterRequest{Identifier: "x2", Password: "pass123",
			Identifiers: []api.Identifier{{Type: api.IdentifierTypeEmail, Value: "dave@corp.example"}}}},
	}
	// email 占位：dave 挂 email 标识。
	if err := e.LinkIdentifier(ctx, mustID(t, svc, ctx, "dave"),
		api.Identifier{Type: api.IdentifierTypeEmail, Value: "dave@corp.example"}); err != nil {
		t.Fatalf("link dave email: %v", err)
	}
	for _, tc := range cases {
		if _, err := svc.Register(ctx, &tc.req); statusCodes(err) != 409 {
			t.Fatalf("%s = %v, want 409", tc.name, err)
		}
	}
	// phone 值撞 erin 的主标识列（标识表无此行）→ 409（跨键空间查重）。
	if _, err := svc.Register(ctx, &api.RegisterRequest{Identifier: "x3", Password: "pass123",
		Identifiers: []api.Identifier{{Type: api.IdentifierTypePhone, Value: "erin"}}}); statusCodes(err) != 409 {
		t.Fatalf("phone vs other primary = %v, want 409", err)
	}
	// phone 值等于自己的主标识：同身份语义，不冲突，登录键冗余归一。
	if _, err := svc.Register(ctx, &api.RegisterRequest{Identifier: "13700137001", Password: "pass123",
		Identifiers: []api.Identifier{{Type: api.IdentifierTypePhone, Value: "13700137001"}}}); err != nil {
		t.Fatalf("phone == own primary: %v", err)
	}
	// 格式：空 type/value → 400。
	if _, err := svc.Register(ctx, &api.RegisterRequest{Identifier: "x4", Password: "pass123",
		Identifiers: []api.Identifier{{Type: api.IdentifierTypePhone}}}); statusCodes(err) != 400 {
		t.Fatalf("blank identifier value = %v, want 400", err)
	}
}

// TestRegisterIdentifiersUnassembled 未装配 IdentifierStore：不带标识照常（内核
// 语义零改动），携带非空标识 → 501 不静默丢弃。
func TestRegisterIdentifiersUnassembled(t *testing.T) {
	ctx := context.Background()
	svc, _ := newEngine(t, newIdentDB(t), localiam.Config{})

	if _, err := svc.Register(ctx, &api.RegisterRequest{Identifier: "plain", Password: "pass123",
		Identifiers: nil}); err != nil {
		t.Fatalf("register without identifiers: %v", err)
	}
	if _, err := svc.Register(ctx, &api.RegisterRequest{Identifier: "with-idents", Password: "pass123",
		Identifiers: []api.Identifier{{Type: api.IdentifierTypeEmail, Value: "x@y.z"}}}); statusCodes(err) != 501 {
		t.Fatalf("register with identifiers unassembled = %v, want 501", err)
	}
	// LinkIdentifier/UnlinkIdentifier/ListIdentifiers 未装配 → 501。
	e := svc.(api.EIAMService)
	if err := e.LinkIdentifier(ctx, "any", api.Identifier{Type: "email", Value: "x"}); statusCodes(err) != 501 {
		t.Fatalf("link unassembled = %v, want 501", err)
	}
	if err := e.UnlinkIdentifier(ctx, "any", "email", "x"); statusCodes(err) != 501 {
		t.Fatalf("unlink unassembled = %v, want 501", err)
	}
	if _, err := e.ListIdentifiers(ctx, "any"); statusCodes(err) != 501 {
		t.Fatalf("list unassembled = %v, want 501", err)
	}
}

// TestLinkSemantics Link 双向查重 + phone 单向联动：
//   - 主标识列为空 → 挂 phone 回填主标识列（可作第一级键登录）；
//   - 主标识列非空且 ≠ v → 只写标识表不回填不冲突；
//   - 同身份幂等、跨身份 409、phone 撞他人主标识列 409；
//   - email 永不动主标识列。
func TestLinkSemantics(t *testing.T) {
	ctx := context.Background()
	svc, store, _ := newIdentEngine(t, localiam.Config{TokenTTL: time.Hour})
	e := svc.(api.EIAMService)

	// 匿名身份（主标识列空）：EnsureIdentity 式建档走 raw Create。
	anon := &api.Record{Identity: api.Identity{ID: api.NewUUID(), Identifier: "", Status: api.StatusNormal}}
	if err := store.Create(ctx, anon); err != nil {
		t.Fatalf("create anonymous: %v", err)
	}
	// 空主标识挂 phone → 回填。
	if err := e.LinkIdentifier(ctx, anon.ID, api.Identifier{Type: api.IdentifierTypePhone, Value: "13600136000"}); err != nil {
		t.Fatalf("link phone to anonymous: %v", err)
	}
	got, err := store.GetByIdentifier(ctx, "13600136000")
	if err != nil || got.ID != anon.ID {
		t.Fatalf("phone backfilled primary = %+v, %v", got, err)
	}

	// alice 主标识非 phone 格式：挂 phone 不回填不冲突。
	if _, err := svc.Register(ctx, &api.RegisterRequest{Identifier: "alice", Password: "pass123"}); err != nil {
		t.Fatalf("register alice: %v", err)
	}
	alice := mustID(t, svc, ctx, "alice")
	if err := e.LinkIdentifier(ctx, alice, api.Identifier{Type: api.IdentifierTypePhone, Value: "13500135000"}); err != nil {
		t.Fatalf("link phone to alice: %v", err)
	}
	if got, err := store.GetByIdentifier(ctx, "alice"); err != nil || got.Identifier != "alice" {
		t.Fatalf("alice primary overwritten: %+v, %v", got, err)
	}
	if _, err := store.GetByIdentifier(ctx, "13500135000"); !errors.Is(err, api.ErrNotFound) {
		t.Fatalf("phone leaked into primary column: %v", err)
	}
	// phone 作为第二级键可登录。
	if _, err := svc.Login(ctx, &api.LoginRequest{Identifier: "13500135000", Password: "pass123"}); err != nil {
		t.Fatalf("login by alice phone: %v", err)
	}

	// 同身份幂等 nil；跨身份 409。
	if err := e.LinkIdentifier(ctx, alice, api.Identifier{Type: api.IdentifierTypePhone, Value: "13500135000"}); err != nil {
		t.Fatalf("idempotent link = %v, want nil", err)
	}
	if err := e.LinkIdentifier(ctx, anon.ID, api.Identifier{Type: api.IdentifierTypePhone, Value: "13500135000"}); statusCodes(err) != 409 {
		t.Fatalf("cross-identity link = %v, want 409", err)
	}
	// phone 撞他人主标识列 → 409。
	if err := e.LinkIdentifier(ctx, anon.ID, api.Identifier{Type: api.IdentifierTypePhone, Value: "alice"}); statusCodes(err) != 409 {
		t.Fatalf("phone vs alice primary = %v, want 409", err)
	}
	// email 永不动主标识列。
	if err := e.LinkIdentifier(ctx, anon.ID, api.Identifier{Type: api.IdentifierTypeEmail, Value: "anon@corp.example"}); err != nil {
		t.Fatalf("link email: %v", err)
	}
	if got, err := store.GetByIdentifier(ctx, "13600136000"); err != nil || got.ID != anon.ID {
		t.Fatalf("email touched primary: %+v, %v", got, err)
	}

	// 守卫：未知身份 404；空参数 400。
	if err := e.LinkIdentifier(ctx, "no-such-id", api.Identifier{Type: "email", Value: "x"}); statusCodes(err) != 404 {
		t.Fatalf("link unknown identity = %v, want 404", err)
	}
	if err := e.LinkIdentifier(ctx, "", api.Identifier{Type: "email", Value: "x"}); statusCodes(err) != 400 {
		t.Fatalf("link empty identity = %v, want 400", err)
	}
}

// TestUnlinkSemantics Unlink：phone 且主标识列 == value → 一并清空；主标识列
// ≠ value → 不动；不存在幂等 nil；非 phone 不动主标识列。
func TestUnlinkSemantics(t *testing.T) {
	ctx := context.Background()
	svc, store, _ := newIdentEngine(t, localiam.Config{TokenTTL: time.Hour})
	e := svc.(api.EIAMService)

	if _, err := svc.Register(ctx, &api.RegisterRequest{Identifier: "13700137000", Password: "pass123"}); err != nil {
		t.Fatalf("register: %v", err)
	}
	who := mustID(t, svc, ctx, "13700137000")
	if err := e.LinkIdentifier(ctx, who, api.Identifier{Type: api.IdentifierTypePhone, Value: "13700137000"}); err != nil {
		t.Fatalf("link own phone: %v", err)
	}
	if err := e.LinkIdentifier(ctx, who, api.Identifier{Type: api.IdentifierTypeEmail, Value: "u@corp.example"}); err != nil {
		t.Fatalf("link email: %v", err)
	}

	// 摘 email：主标识列（恰好是 phone 值）不受影响。
	if err := e.UnlinkIdentifier(ctx, who, api.IdentifierTypeEmail, "u@corp.example"); err != nil {
		t.Fatalf("unlink email: %v", err)
	}
	if _, err := store.GetByIdentifier(ctx, "13700137000"); err != nil {
		t.Fatalf("unlink email cleared primary: %v", err)
	}
	list, _ := e.ListIdentifiers(ctx, who)
	if len(list) != 1 || list[0].Type != api.IdentifierTypePhone {
		t.Fatalf("after unlink email, list = %+v", list)
	}

	// 摘 phone 且主标识列同值 → 一并清空。
	if err := e.UnlinkIdentifier(ctx, who, api.IdentifierTypePhone, "13700137000"); err != nil {
		t.Fatalf("unlink phone: %v", err)
	}
	if _, err := store.GetByIdentifier(ctx, "13700137000"); !errors.Is(err, api.ErrNotFound) {
		t.Fatalf("unlink phone left primary: %v", err)
	}
	// 重复摘（不存在）幂等 nil。
	if err := e.UnlinkIdentifier(ctx, who, api.IdentifierTypePhone, "13700137000"); err != nil {
		t.Fatalf("idempotent unlink = %v, want nil", err)
	}
	// 守卫：未知身份 404；空参数 400。
	if err := e.UnlinkIdentifier(ctx, "no-such-id", "email", "x"); statusCodes(err) != 404 {
		t.Fatalf("unlink unknown identity = %v, want 404", err)
	}
	if err := e.UnlinkIdentifier(ctx, "", "email", "x"); statusCodes(err) != 400 {
		t.Fatalf("unlink empty identity = %v, want 400", err)
	}
}

// TestEnsureMemberWithIdentifiers 管理面建档同批挂标识：新身份 + 既有身份
// 两条路径都挂载；第二级键登录过租户门（单租户静默钉死）。
func TestEnsureMemberWithIdentifiers(t *testing.T) {
	ctx := context.Background()
	svc, _, _ := newIdentFullEngine(t, localiam.Config{TokenTTL: time.Hour})
	e := svc.(api.EIAMService)

	if _, err := e.CreateTenant(ctx, &api.TenantRequest{Code: "acme", Name: "ACME"}); err != nil {
		t.Fatalf("create tenant: %v", err)
	}

	// 新身份建档 + 同批挂 phone/email。
	m, err := e.EnsureMember(ctx, &api.EnsureMemberRequest{
		Identifier: "frank", TenantCode: "acme",
		Identifiers: []api.Identifier{
			{Type: api.IdentifierTypePhone, Value: "13811112222"},
			{Type: api.IdentifierTypeEmail, Value: "frank@acme.example"},
		},
	})
	if err != nil {
		t.Fatalf("ensure member with identifiers: %v", err)
	}
	list, err := e.ListIdentifiers(ctx, m.IdentityID)
	if err != nil || len(list) != 2 {
		t.Fatalf("identifiers = %+v, %v; want 2", list, err)
	}
	// 第二级键解析到员工：候选集可查（免密缝）；空口令摘要下 Login 恒 401
	//（与主标识路径同款口径，不因第二级键放宽）。
	refs, err := e.ListTenantOptions(ctx, "13811112222")
	if err != nil || len(refs) != 1 || refs[0].Code != "acme" {
		t.Fatalf("options by phone = %+v, %v; want [acme]", refs, err)
	}
	if _, err := svc.Login(ctx, &api.LoginRequest{Identifier: "13811112222", Password: "pass123"}); statusCodes(err) != 401 {
		t.Fatalf("empty-hash member login by phone = %v, want 401", err)
	}

	// 既有身份（Register 建、带口令）挂成员 + 同批挂标识：err==nil 回填分支。
	if _, err := svc.Register(ctx, &api.RegisterRequest{Identifier: "gina", Password: "pass123"}); err != nil {
		t.Fatalf("register gina: %v", err)
	}
	if _, err := e.EnsureMember(ctx, &api.EnsureMemberRequest{
		Identifier: "gina", TenantCode: "acme",
		Identifiers: []api.Identifier{{Type: api.IdentifierTypeEmail, Value: "gina@acme.example"}},
	}); err != nil {
		t.Fatalf("ensure existing member: %v", err)
	}
	sess2, err := svc.Login(ctx, &api.LoginRequest{Identifier: "gina@acme.example", Password: "pass123"})
	if err != nil {
		t.Fatalf("login gina by email: %v", err)
	}
	if sess2.Principal.TenantCode != "acme" {
		t.Fatalf("gina tenant = %q, want acme", sess2.Principal.TenantCode)
	}
}

// TestEnsureMemberSecondaryKeyLookup 管理面键解析与登录同键空间：主标识列
// miss、标识表 hit（henry 的 phone）→ 解析到既有身份，幂等挂成员、不新建
// 第二个身份、不覆写主标识列——"主标识列 miss、标识表 hit"不会产生跨键歧义
// 的重复建档（写入侧反向冲突由 Link/Register 查重 + 唯一索引兜底，见
// TestLinkSemantics/TestRegisterIdentifierConflicts）。
func TestEnsureMemberSecondaryKeyLookup(t *testing.T) {
	ctx := context.Background()
	svc, store, _ := newIdentFullEngine(t, localiam.Config{TokenTTL: time.Hour})
	e := svc.(api.EIAMService)

	if _, err := e.CreateTenant(ctx, &api.TenantRequest{Code: "acme", Name: "ACME"}); err != nil {
		t.Fatalf("create tenant: %v", err)
	}
	henry, err := e.EnsureMember(ctx, &api.EnsureMemberRequest{Identifier: "henry", TenantCode: "acme",
		Identifiers: []api.Identifier{{Type: api.IdentifierTypePhone, Value: "13900001111"}}})
	if err != nil {
		t.Fatalf("ensure henry: %v", err)
	}

	// 用 phone 值作 Identifier 再调一次：同一个人，幂等。
	again, err := e.EnsureMember(ctx, &api.EnsureMemberRequest{Identifier: "13900001111", TenantCode: "acme"})
	if err != nil {
		t.Fatalf("ensure by phone key: %v", err)
	}
	if again.IdentityID != henry.IdentityID {
		t.Fatalf("phone key resolved to %s, want %s（不得重复建档）", again.IdentityID, henry.IdentityID)
	}
	if got, err := store.GetByIdentifier(ctx, "henry"); err != nil || got.Identifier != "henry" {
		t.Fatalf("primary overwritten by phone key: %+v, %v", got, err)
	}

	// phone 键 + 新租户：解析到 henry，挂第二个成员关系。
	if _, err := e.CreateTenant(ctx, &api.TenantRequest{Code: "beta", Name: "Beta"}); err != nil {
		t.Fatalf("create beta: %v", err)
	}
	if _, err := e.EnsureMember(ctx, &api.EnsureMemberRequest{Identifier: "13900001111", TenantCode: "beta"}); err != nil {
		t.Fatalf("ensure by phone key to beta: %v", err)
	}
	refs, err := e.ListTenantOptions(ctx, "henry")
	if err != nil || len(refs) != 2 {
		t.Fatalf("henry tenants = %+v, %v; want 2", refs, err)
	}
}

// TestExchangeSessionBySecondary 兑换缝与 Login 同键空间：第二级键可兑换新会话。
func TestExchangeSessionBySecondary(t *testing.T) {
	ctx := context.Background()
	svc, _, _ := newIdentEngine(t, localiam.Config{TokenTTL: time.Hour})
	e := svc.(api.EIAMService)

	if _, err := svc.Register(ctx, &api.RegisterRequest{Identifier: "ivan", Password: "pass123"}); err != nil {
		t.Fatalf("register: %v", err)
	}
	if err := e.LinkIdentifier(ctx, mustID(t, svc, ctx, "ivan"), api.Identifier{Type: api.IdentifierTypeEmail, Value: "ivan@corp.example"}); err != nil {
		t.Fatalf("link: %v", err)
	}
	// 兑换缝信任语义：宿主自验凭证后按标识换会话——第二级键同键空间。
	second, err := svc.ExchangeSession(ctx, "ivan@corp.example")
	if err != nil {
		t.Fatalf("exchange by email: %v", err)
	}
	if second.Principal.Identifier != "ivan" {
		t.Fatalf("exchange principal = %+v", second.Principal)
	}
	if _, err := svc.ExchangeSession(ctx, "nobody@corp.example"); statusCodes(err) != 404 {
		t.Fatalf("exchange unknown = %v, want 404", err)
	}
}

// TestTenantFlowBySecondaryIdentifier 多租户全链路用第二级键走一遍：
// Login（email）→ PendingError → ListTenantOptions（phone）→ SelectTenant
// 免密路径（email）→ 目标租户会话。
func TestTenantFlowBySecondaryIdentifier(t *testing.T) {
	ctx := context.Background()
	svc, _, _ := newIdentFullEngine(t, localiam.Config{TokenTTL: time.Hour})
	e := svc.(api.EIAMService)

	for _, tn := range []struct{ code, name string }{{"acme", "ACME"}, {"beta", "Beta"}} {
		if _, err := e.CreateTenant(ctx, &api.TenantRequest{Code: tn.code, Name: tn.name}); err != nil {
			t.Fatalf("create tenant %s: %v", tn.code, err)
		}
	}
	if _, err := svc.Register(ctx, &api.RegisterRequest{Identifier: "jack", Password: "pass123",
		Identifiers: []api.Identifier{
			{Type: api.IdentifierTypePhone, Value: "13855556666"},
			{Type: api.IdentifierTypeEmail, Value: "jack@corp.example"},
		}}); err != nil {
		t.Fatalf("register jack: %v", err)
	}
	for _, tc := range []string{"acme", "beta"} {
		if _, err := e.EnsureMember(ctx, &api.EnsureMemberRequest{Identifier: "jack", TenantCode: tc}); err != nil {
			t.Fatalf("ensure member %s: %v", tc, err)
		}
	}

	// email 登录 → 多成员关系下发 PendingError。
	_, err := svc.Login(ctx, &api.LoginRequest{Identifier: "jack@corp.example", Password: "pass123"})
	var pending *api.PendingError
	if !errors.As(err, &pending) || pending.Kind != api.PendingTenantSelection {
		t.Fatalf("login by email = %v, want tenant_selection_required", err)
	}
	// phone 查候选集。
	refs, err := e.ListTenantOptions(ctx, "13855556666")
	if err != nil || len(refs) != 2 {
		t.Fatalf("list options by phone = %+v, %v; want 2", refs, err)
	}
	// email 走 SelectTenant 免密路径。
	sess, err := svc.SelectTenant(ctx, &api.SelectTenantRequest{
		SelectionToken: pending.SelectionToken, Identifier: "jack@corp.example", TenantCode: "beta",
	})
	if err != nil {
		t.Fatalf("select tenant by email: %v", err)
	}
	if p, err := svc.Verify(ctx, sess.Token); err != nil || p.TenantCode != "beta" {
		t.Fatalf("verify: p=%+v err=%v", p, err)
	}
}

// TestIdentifierKernelRegression 装配标识目录但不装配租户：普通账号（无成员
// 关系）登录路径与内核语义一致（无租户门），主标识键照常工作。
func TestIdentifierKernelRegression(t *testing.T) {
	ctx := context.Background()
	svc, _, _ := newIdentEngine(t, localiam.Config{TokenTTL: time.Hour})

	if _, err := svc.Register(ctx, &api.RegisterRequest{Identifier: "kate", Password: "pass123"}); err != nil {
		t.Fatalf("register: %v", err)
	}
	sess, err := svc.Login(ctx, &api.LoginRequest{Identifier: "kate", Password: "pass123"})
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	if sess.Principal.TenantCode != "" || sess.Principal.Tier != "" || sess.Principal.DataScope != "" {
		t.Fatalf("kernel principal polluted: %+v", sess.Principal)
	}
}
