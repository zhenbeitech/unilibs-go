package local_test

// EIAM 批次四（机器身份与 AI Agent，DESIGN-EIAM §2.7/§4.8）测试：service-account
// 登记/轮换/状态机、client_credentials 登录（凭证面 401 不泄露存在性、状态门、
// agent 登记行 fail-closed 门 P5）、机器会话的 Verify 分流与 Principal 填充
//（opaque/jwt 双载体）、retire 批量作废 opaque 会话、AIC 格式校验与五态状态机、
// 未装配 501 与人类路径回归。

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

// newMachineDB 在既有四表之外补 iam_machines/iam_agent_identities。
func newMachineDB(t *testing.T) *gorm.DB {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	if err := db.AutoMigrate(&localiam.IdentityModel{}, &localiam.SessionModel{}, &localiam.RoleAssignmentModel{},
		&localiam.LoginFailureModel{}, &localiam.MachineModel{}, &localiam.AgentModel{}); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return db
}

// newMachineEngine 构造装配了机器域（MachineStore+AgentIdentityStore）的引擎。
func newMachineEngine(t *testing.T, cfg localiam.Config) (api.Service, *localiam.GormIdentityStore, *gorm.DB) {
	t.Helper()
	db := newMachineDB(t)
	svc, store := newEngine(t, db, cfg,
		localiam.WithMachines(localiam.NewGormMachineStore(db), localiam.NewGormAgentStore(db)))
	return svc, store, db
}

// registerMachine 建号便捷封装（断言不炸）。
func registerMachine(t *testing.T, e api.EIAMService, ctx context.Context, clientID string) *api.MachineCredentials {
	t.Helper()
	creds, err := e.RegisterMachine(ctx, &api.MachineRequest{
		ClientID: clientID, DisplayName: "bot", Tier: string(api.TierEnterprise),
	})
	if err != nil {
		t.Fatalf("register machine %q: %v", clientID, err)
	}
	return creds
}

// TestRegisterMachine 建 service-account：client_id 服务端生成（agent- 前缀）或
// 显式指定；secret 一次性返回；client_id 冲突 → 409；未知 status 值由登录门拒。
func TestRegisterMachine(t *testing.T) {
	ctx := context.Background()
	svc, _, _ := newMachineEngine(t, localiam.Config{TokenTTL: time.Hour})
	e := svc.(api.EIAMService)

	creds := registerMachine(t, e, ctx, "")
	if creds.Machine == nil || creds.Machine.ClientID == "" ||
		!hasPrefix(creds.Machine.ClientID, "agent-") {
		t.Fatalf("generated machine = %+v, want agent- prefixed", creds.Machine)
	}
	if len(creds.ClientSecret) < 32 {
		t.Fatalf("secret too short: %d chars", len(creds.ClientSecret))
	}
	if creds.Machine.Status != api.MachineStatusActive || creds.Machine.Tier != string(api.TierEnterprise) {
		t.Fatalf("machine = %+v", creds.Machine)
	}

	// 显式 client_id + 冲突。
	creds2, err := e.RegisterMachine(ctx, &api.MachineRequest{ClientID: "ci-bot", DisplayName: "CI"})
	if err != nil || creds2.Machine.ClientID != "ci-bot" {
		t.Fatalf("explicit client_id: %+v, %v", creds2.Machine, err)
	}
	if _, err := e.RegisterMachine(ctx, &api.MachineRequest{ClientID: "ci-bot"}); statusCodes(err) != 409 {
		t.Fatalf("duplicate client_id = %v, want 409", err)
	}

	// machine 不会混入身份目录（人类登录键空间隔离）。
	if _, err := svc.GetByIdentifier(ctx, creds2.Machine.ClientID); !errors.Is(err, api.ErrNotFound) {
		t.Fatalf("machine leaked into identity directory: %v", err)
	}
}

func hasPrefix(s, p string) bool { return len(s) >= len(p) && s[:len(p)] == p }

// TestLoginMachine client_credentials：成功签发 ptype=machine 会话；错误凭证与
// 未知 client 同码 401（不泄露存在性）；空凭证 → 400。
func TestLoginMachine(t *testing.T) {
	ctx := context.Background()
	svc, _, _ := newMachineEngine(t, localiam.Config{TokenTTL: time.Hour})
	e := svc.(api.EIAMService)
	creds := registerMachine(t, e, ctx, "")

	sess, err := e.LoginMachine(ctx, &api.MachineLoginRequest{
		ClientID: creds.Machine.ClientID, ClientSecret: creds.ClientSecret})
	if err != nil {
		t.Fatalf("login machine: %v", err)
	}
	if sess.Principal.PrincipalType != api.PrincipalTypeMachine {
		t.Fatalf("principal type = %q, want machine", sess.Principal.PrincipalType)
	}
	// Tier 缺省取 machine 行（enterprise）。
	if sess.Principal.Tier != string(api.TierEnterprise) {
		t.Fatalf("machine session tier = %q, want enterprise", sess.Principal.Tier)
	}
	if sess.Principal.TenantCode != "" || sess.Principal.DataScope != "" {
		t.Fatalf("machine session polluted tenant/scope: %+v", sess.Principal)
	}
	// Verify 分流：Principal 从 machine 行填充。
	p, err := svc.Verify(ctx, sess.Token)
	if err != nil {
		t.Fatalf("verify machine session: %v", err)
	}
	if p.PrincipalType != api.PrincipalTypeMachine || p.Identifier != creds.Machine.ClientID {
		t.Fatalf("verified principal = %+v", p)
	}
	// 请求 Tier 覆盖（tier 是会话属性）。
	sess2, err := e.LoginMachine(ctx, &api.MachineLoginRequest{
		ClientID: creds.Machine.ClientID, ClientSecret: creds.ClientSecret, Tier: string(api.TierPlatform)})
	if err != nil || sess2.Principal.Tier != string(api.TierPlatform) {
		t.Fatalf("tier override: %+v, %v", sess2.Principal, err)
	}

	// 凭证面：未知 client 与错 secret 同码 401。
	if _, err := e.LoginMachine(ctx, &api.MachineLoginRequest{
		ClientID: "no-such", ClientSecret: "x"}); statusCodes(err) != 401 {
		t.Fatalf("unknown client = %v, want 401", err)
	}
	if _, err := e.LoginMachine(ctx, &api.MachineLoginRequest{
		ClientID: creds.Machine.ClientID, ClientSecret: "wrong-secret"}); statusCodes(err) != 401 {
		t.Fatalf("wrong secret = %v, want 401", err)
	}
	if _, err := e.LoginMachine(ctx, &api.MachineLoginRequest{ClientID: ""}); statusCodes(err) != 400 {
		t.Fatalf("blank credentials = %v, want 400", err)
	}
}

// TestLoginMachineStatusGate status 非 active → 403（suspended/retired）。
func TestLoginMachineStatusGate(t *testing.T) {
	ctx := context.Background()
	svc, _, _ := newMachineEngine(t, localiam.Config{TokenTTL: time.Hour})
	e := svc.(api.EIAMService)
	creds := registerMachine(t, e, ctx, "")

	if err := e.SetMachineStatus(ctx, creds.Machine.ClientID, api.MachineStatusSuspended); err != nil {
		t.Fatalf("suspend: %v", err)
	}
	if _, err := e.LoginMachine(ctx, &api.MachineLoginRequest{
		ClientID: creds.Machine.ClientID, ClientSecret: creds.ClientSecret}); statusCodes(err) != 403 {
		t.Fatalf("suspended login = %v, want 403", err)
	}
	if err := e.SetMachineStatus(ctx, creds.Machine.ClientID, api.MachineStatusRetired); err != nil {
		t.Fatalf("retire: %v", err)
	}
	if _, err := e.LoginMachine(ctx, &api.MachineLoginRequest{
		ClientID: creds.Machine.ClientID, ClientSecret: creds.ClientSecret}); statusCodes(err) != 403 {
		t.Fatalf("retired login = %v, want 403", err)
	}
}

// TestLoginMachineAgentGate 登记行门（典范 P5）：无登记行放行；任一登记行
// 非 registered → 403 fail-closed（pending/suspended/rejected/revoked）。
func TestLoginMachineAgentGate(t *testing.T) {
	ctx := context.Background()
	svc, _, _ := newMachineEngine(t, localiam.Config{TokenTTL: time.Hour})
	e := svc.(api.EIAMService)
	creds := registerMachine(t, e, ctx, "")
	login := func() error {
		_, err := e.LoginMachine(ctx, &api.MachineLoginRequest{
			ClientID: creds.Machine.ClientID, ClientSecret: creds.ClientSecret})
		return err
	}

	// 无登记行：普通 service-account 放行。
	if err := login(); err != nil {
		t.Fatalf("plain service-account blocked: %v", err)
	}
	// registered 登记行：放行。
	if _, err := e.RegisterAgent(ctx, &api.AgentRequest{
		MachineID: creds.Machine.ID, AIC: "1.2.156.44.1", AICType: api.AICTypeOntology}); err != nil {
		t.Fatalf("register agent: %v", err)
	}
	if err := login(); err != nil {
		t.Fatalf("registered agent blocked: %v", err)
	}
	// 挂起 → fail-closed。
	if _, err := e.SuspendAgent(ctx, "1.2.156.44.1"); err != nil {
		t.Fatalf("suspend agent: %v", err)
	}
	if err := login(); statusCodes(err) != 403 {
		t.Fatalf("suspended agent gate = %v, want 403", err)
	}
	// 恢复 → 放行；再加一条 pending 登记行 → 多行任一非 registered 仍 403。
	if _, err := e.ResumeAgent(ctx, "1.2.156.44.1"); err != nil {
		t.Fatalf("resume agent: %v", err)
	}
	if _, err := e.RegisterAgent(ctx, &api.AgentRequest{
		MachineID: creds.Machine.ID, AIC: "1.2.156.44.2", AICType: api.AICTypeEntity,
		OntologyAIC: "1.2.156.44.1", Status: api.AICStatusPending}); err != nil {
		t.Fatalf("register pending agent: %v", err)
	}
	if err := login(); statusCodes(err) != 403 {
		t.Fatalf("mixed-status gate = %v, want 403", err)
	}
}

// TestRotateMachineSecret 轮换：旧 secret 401、新 secret 可登录；未知 client → 404。
func TestRotateMachineSecret(t *testing.T) {
	ctx := context.Background()
	svc, _, _ := newMachineEngine(t, localiam.Config{TokenTTL: time.Hour})
	e := svc.(api.EIAMService)
	creds := registerMachine(t, e, ctx, "")

	next, err := e.RotateMachineSecret(ctx, creds.Machine.ClientID)
	if err != nil || next == creds.ClientSecret {
		t.Fatalf("rotate: %q, %v", next, err)
	}
	if _, err := e.LoginMachine(ctx, &api.MachineLoginRequest{
		ClientID: creds.Machine.ClientID, ClientSecret: creds.ClientSecret}); statusCodes(err) != 401 {
		t.Fatalf("old secret = %v, want 401", err)
	}
	if _, err := e.LoginMachine(ctx, &api.MachineLoginRequest{
		ClientID: creds.Machine.ClientID, ClientSecret: next}); err != nil {
		t.Fatalf("new secret login: %v", err)
	}
	if _, err := e.RotateMachineSecret(ctx, "no-such"); statusCodes(err) != 404 {
		t.Fatalf("rotate unknown = %v, want 404", err)
	}
}

// TestMachineStateMachine machine 状态机：active ⇄ suspended；→ retired 终态；
// 终态再迁移与未知状态值 → 400；未知 client → 404。
func TestMachineStateMachine(t *testing.T) {
	ctx := context.Background()
	svc, _, _ := newMachineEngine(t, localiam.Config{TokenTTL: time.Hour})
	e := svc.(api.EIAMService)
	creds := registerMachine(t, e, ctx, "")

	// active → suspended → active 合法。
	for _, st := range []string{api.MachineStatusSuspended, api.MachineStatusActive} {
		if err := e.SetMachineStatus(ctx, creds.Machine.ClientID, st); err != nil {
			t.Fatalf("transition %s: %v", st, err)
		}
	}
	// 非法目标值 / 未知 client。
	if err := e.SetMachineStatus(ctx, creds.Machine.ClientID, "bogus"); statusCodes(err) != 400 {
		t.Fatalf("bogus status = %v, want 400", err)
	}
	if err := e.SetMachineStatus(ctx, "no-such", api.MachineStatusSuspended); statusCodes(err) != 404 {
		t.Fatalf("unknown client = %v, want 404", err)
	}
	// retired 终态：任何再迁移 → 400。
	if err := e.SetMachineStatus(ctx, creds.Machine.ClientID, api.MachineStatusRetired); err != nil {
		t.Fatalf("retire: %v", err)
	}
	for _, st := range []string{api.MachineStatusActive, api.MachineStatusSuspended, api.MachineStatusRetired} {
		if err := e.SetMachineStatus(ctx, creds.Machine.ClientID, st); statusCodes(err) != 400 {
			t.Fatalf("retired → %s = %v, want 400", st, err)
		}
	}
}

// TestMachineRetireRevokesOpaqueSessions retire 同批作废 opaque 会话：
// Verify 立即 401（会话行删除）；suspend 只断流不删行（Verify 403）。
func TestMachineRetireRevokesOpaqueSessions(t *testing.T) {
	ctx := context.Background()
	svc, _, _ := newMachineEngine(t, localiam.Config{TokenTTL: time.Hour})
	e := svc.(api.EIAMService)
	creds := registerMachine(t, e, ctx, "")

	sess, err := e.LoginMachine(ctx, &api.MachineLoginRequest{
		ClientID: creds.Machine.ClientID, ClientSecret: creds.ClientSecret})
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	if err := e.SetMachineStatus(ctx, creds.Machine.ClientID, api.MachineStatusSuspended); err != nil {
		t.Fatalf("suspend: %v", err)
	}
	if _, err := svc.Verify(ctx, sess.Token); statusCodes(err) != 403 {
		t.Fatalf("suspended verify = %v, want 403", err)
	}
	if err := e.SetMachineStatus(ctx, creds.Machine.ClientID, api.MachineStatusActive); err != nil {
		t.Fatalf("resume: %v", err)
	}
	if err := e.SetMachineStatus(ctx, creds.Machine.ClientID, api.MachineStatusRetired); err != nil {
		t.Fatalf("retire: %v", err)
	}
	if _, err := svc.Verify(ctx, sess.Token); statusCodes(err) != 401 {
		t.Fatalf("retired verify = %v, want 401 (session revoked)", err)
	}
}

// TestMachineJWTMode jwt 载体：ptype 进 claims、Verify 读回；retire 无吊销但
// Verify 按状态断流（403，文档化差异）。
func TestMachineJWTMode(t *testing.T) {
	ctx := context.Background()
	svc, _, _ := newMachineEngine(t, localiam.Config{
		TokenMode: localiam.TokenModeJWT, JWTSecret: "test-secret", TokenTTL: time.Hour})
	e := svc.(api.EIAMService)
	creds := registerMachine(t, e, ctx, "")

	sess, err := e.LoginMachine(ctx, &api.MachineLoginRequest{
		ClientID: creds.Machine.ClientID, ClientSecret: creds.ClientSecret})
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	p, err := svc.Verify(ctx, sess.Token)
	if err != nil || p.PrincipalType != api.PrincipalTypeMachine {
		t.Fatalf("jwt verify: %+v, %v", p, err)
	}
	if err := e.SetMachineStatus(ctx, creds.Machine.ClientID, api.MachineStatusRetired); err != nil {
		t.Fatalf("retire: %v", err)
	}
	// jwt 无吊销：令牌本身有效，但 Verify 的状态断流 → 403。
	if _, err := svc.Verify(ctx, sess.Token); statusCodes(err) != 403 {
		t.Fatalf("jwt retired verify = %v, want 403", err)
	}
}

// TestMachinePermissions 机器权限码走宿主装配（registry/角色）：subject 即
// client_id，AssignRoles 按 client_id 挂角色 → 会话冻结权限码。
func TestMachinePermissions(t *testing.T) {
	ctx := context.Background()
	db := newMachineDB(t)
	registry := api.NewPermissionRegistry()
	registry.RegisterRole("m2m", "api:invoke")
	svc, _ := newEngine(t, db, localiam.Config{TokenTTL: time.Hour},
		localiam.WithRoles(localiam.NewGormRoleStore(db)),
		localiam.WithRegistry(registry),
		localiam.WithMachines(localiam.NewGormMachineStore(db), localiam.NewGormAgentStore(db)))
	e := svc.(api.EIAMService)
	creds := registerMachine(t, e, ctx, "")

	if err := svc.AssignRoles(ctx, creds.Machine.ClientID, []string{"m2m"}); err != nil {
		t.Fatalf("assign roles: %v", err)
	}
	sess, err := e.LoginMachine(ctx, &api.MachineLoginRequest{
		ClientID: creds.Machine.ClientID, ClientSecret: creds.ClientSecret})
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	if len(sess.Principal.PermissionCodes) != 1 || sess.Principal.PermissionCodes[0] != "api:invoke" {
		t.Fatalf("machine codes = %v", sess.Principal.PermissionCodes)
	}
	// opaque 冻结进会话行：Verify 原样还原。
	p, err := svc.Verify(ctx, sess.Token)
	if err != nil || len(p.PermissionCodes) != 1 || p.PermissionCodes[0] != "api:invoke" {
		t.Fatalf("verified machine codes: %+v, %v", p, err)
	}
}

// TestRegisterAgentValidation 格式校验面：OID 串/≤64/type 二值/entity 必带
// ontology/本体禁带 ontology/状态五值；缺省 registered+manual+RegisteredAt。
func TestRegisterAgentValidation(t *testing.T) {
	ctx := context.Background()
	svc, _, _ := newMachineEngine(t, localiam.Config{TokenTTL: time.Hour})
	e := svc.(api.EIAMService)
	creds := registerMachine(t, e, ctx, "")

	// 缺省路径。
	a, err := e.RegisterAgent(ctx, &api.AgentRequest{
		MachineID: creds.Machine.ID, AIC: "1.2.156.44.100.1", AICType: api.AICTypeEntity,
		OntologyAIC: "1.2.156.44.1"})
	if err != nil {
		t.Fatalf("register agent: %v", err)
	}
	if a.AICStatus != api.AICStatusRegistered || a.Source != "manual" || a.RegisteredAt == nil {
		t.Fatalf("defaults = %+v", a)
	}
	// pending 登记不置 RegisteredAt。
	p, err := e.RegisterAgent(ctx, &api.AgentRequest{
		MachineID: creds.Machine.ID, AIC: "1.2.156.44.100.2", AICType: api.AICTypeEntity,
		OntologyAIC: "1.2.156.44.1", Status: api.AICStatusPending})
	if err != nil || p.RegisteredAt != nil {
		t.Fatalf("pending agent = %+v, %v", p, err)
	}

	bad := []struct {
		name string
		req  api.AgentRequest
	}{
		{"bad-aic-letters", api.AgentRequest{MachineID: creds.Machine.ID, AIC: "not.oid.x", AICType: api.AICTypeOntology}},
		{"bad-aic-empty", api.AgentRequest{MachineID: creds.Machine.ID, AIC: "", AICType: api.AICTypeOntology}},
		{"bad-aic-toolong", api.AgentRequest{MachineID: creds.Machine.ID,
			AIC: "1.2.3." + repeat("9", 60), AICType: api.AICTypeOntology}},
		{"bad-type", api.AgentRequest{MachineID: creds.Machine.ID, AIC: "1.2.3", AICType: "robot"}},
		{"entity-missing-ontology", api.AgentRequest{MachineID: creds.Machine.ID, AIC: "1.2.3", AICType: api.AICTypeEntity}},
		{"ontology-with-target", api.AgentRequest{MachineID: creds.Machine.ID, AIC: "1.2.3",
			AICType: api.AICTypeOntology, OntologyAIC: "1.2.0"}},
		{"bad-status", api.AgentRequest{MachineID: creds.Machine.ID, AIC: "1.2.3",
			AICType: api.AICTypeOntology, Status: "unknown"}},
		{"missing-machine", api.AgentRequest{AIC: "1.2.3", AICType: api.AICTypeOntology}},
	}
	for _, tc := range bad {
		if _, err := e.RegisterAgent(ctx, &tc.req); statusCodes(err) != 400 {
			t.Fatalf("%s = %v, want 400", tc.name, err)
		}
	}
	// aic 冲突 → 409。
	if _, err := e.RegisterAgent(ctx, &api.AgentRequest{
		MachineID: creds.Machine.ID, AIC: "1.2.156.44.100.1", AICType: api.AICTypeOntology}); statusCodes(err) != 409 {
		t.Fatalf("duplicate aic = %v, want 409", err)
	}
	// GetAgentByAIC 精确查 + 404。
	if got, err := e.GetAgentByAIC(ctx, "1.2.156.44.100.1"); err != nil || got.ID != a.ID {
		t.Fatalf("get by aic: %+v, %v", got, err)
	}
	if _, err := e.GetAgentByAIC(ctx, "9.9.9"); statusCodes(err) != 404 {
		t.Fatalf("unknown aic = %v, want 404", err)
	}
}

func repeat(s string, n int) string {
	out := make([]byte, 0, len(s)*n)
	for i := 0; i < n; i++ {
		out = append(out, s...)
	}
	return string(out)
}

// TestAgentStateMachine AIC 五态状态机（§4.8 迁移表）+ 终态不可逆 + revoked
// aic 不可复用；Resume 首次进 registered 补 RegisteredAt。
func TestAgentStateMachine(t *testing.T) {
	ctx := context.Background()
	svc, _, db := newMachineEngine(t, localiam.Config{TokenTTL: time.Hour})
	e := svc.(api.EIAMService)
	creds := registerMachine(t, e, ctx, "")
	st := localiam.NewGormAgentStore(db)

	// pending → registered（Resume 补时刻）→ suspended → registered → revoked。
	p, err := e.RegisterAgent(ctx, &api.AgentRequest{
		MachineID: creds.Machine.ID, AIC: "1.2.156.44.200.1", AICType: api.AICTypeOntology,
		Status: api.AICStatusPending})
	if err != nil {
		t.Fatalf("register pending: %v", err)
	}
	r1, err := e.ResumeAgent(ctx, p.AIC)
	if err != nil || r1.AICStatus != api.AICStatusRegistered || r1.RegisteredAt == nil {
		t.Fatalf("resume: %+v, %v", r1, err)
	}
	if _, err := e.SuspendAgent(ctx, p.AIC); err != nil {
		t.Fatalf("suspend: %v", err)
	}
	if _, err := e.ResumeAgent(ctx, p.AIC); err != nil {
		t.Fatalf("resume from suspended: %v", err)
	}
	rv, err := e.RevokeAgent(ctx, p.AIC)
	if err != nil || rv.AICStatus != api.AICStatusRevoked || rv.RevokedAt == nil {
		t.Fatalf("revoke: %+v, %v", rv, err)
	}
	// 终态不可逆。
	for _, fn := range []func(context.Context, string) (*api.AgentIdentity, error){
		e.SuspendAgent, e.ResumeAgent, e.RevokeAgent} {
		if _, err := fn(ctx, p.AIC); statusCodes(err) != 400 {
			t.Fatalf("revoked transition = %v, want 400", err)
		}
	}
	// revoked 的 aic 不可复用（唯一索引拦截 → 409）。
	if _, err := e.RegisterAgent(ctx, &api.AgentRequest{
		MachineID: creds.Machine.ID, AIC: p.AIC, AICType: api.AICTypeOntology}); statusCodes(err) != 409 {
		t.Fatalf("reuse revoked aic = %v, want 409", err)
	}

	// pending → rejected（agent 身份登记服务端驳回，服务面无该动词，走存储状态机）；
	// rejected 只能 → revoked（不可 Resume）。
	if _, err := e.RegisterAgent(ctx, &api.AgentRequest{
		MachineID: creds.Machine.ID, AIC: "1.2.156.44.200.2", AICType: api.AICTypeOntology,
		Status: api.AICStatusPending}); err != nil {
		t.Fatalf("register pending2: %v", err)
	}
	if err := st.SetStatus(ctx, "1.2.156.44.200.2", api.AICStatusRejected); err != nil {
		t.Fatalf("pending → rejected: %v", err)
	}
	if _, err := e.ResumeAgent(ctx, "1.2.156.44.200.2"); statusCodes(err) != 400 {
		t.Fatalf("rejected → registered = %v, want 400", err)
	}
	if _, err := e.RevokeAgent(ctx, "1.2.156.44.200.2"); err != nil {
		t.Fatalf("rejected → revoked: %v", err)
	}
	// 同态自迁移非法（registered → registered 经 store 拒绝）；未知 aic → 404。
	if err := st.SetStatus(ctx, "1.2.156.44.200.1", api.AICStatusRegistered); statusCodes(err) != 400 {
		t.Fatalf("revoked self/registered self = %v, want 400", err)
	}
	if _, err := e.SuspendAgent(ctx, "9.9.9.9"); statusCodes(err) != 404 {
		t.Fatalf("unknown aic = %v, want 404", err)
	}
}

// TestAgentPendingToRejectedViaStore store 层直达 rejected（服务面无该动词，
// agent 身份登记服务端对接语义：驳回后只可吊销）。
func TestAgentPendingToRejectedViaStore(t *testing.T) {
	ctx := context.Background()
	svc, _, db := newMachineEngine(t, localiam.Config{TokenTTL: time.Hour})
	e := svc.(api.EIAMService)
	creds := registerMachine(t, e, ctx, "")

	if _, err := e.RegisterAgent(ctx, &api.AgentRequest{
		MachineID: creds.Machine.ID, AIC: "1.2.156.44.210.1", AICType: api.AICTypeOntology,
		Status: api.AICStatusPending}); err != nil {
		t.Fatalf("register: %v", err)
	}
	st := localiam.NewGormAgentStore(db)
	if err := st.SetStatus(ctx, "1.2.156.44.210.1", api.AICStatusRejected); err != nil {
		t.Fatalf("pending → rejected: %v", err)
	}
	got, err := e.GetAgentByAIC(ctx, "1.2.156.44.210.1")
	if err != nil || got.AICStatus != api.AICStatusRejected {
		t.Fatalf("rejected agent = %+v, %v", got, err)
	}
	if got.RegisteredAt != nil {
		t.Fatalf("rejected agent has RegisteredAt: %+v", got)
	}
}

// TestAgentLoginFlowPendingReject AI Agent 全生命周期与登录门联动：登记
// pending → 403；Resume → 放行；Suspend → 403；Revoke → 403。
func TestAgentLoginFlowPendingReject(t *testing.T) {
	ctx := context.Background()
	svc, _, _ := newMachineEngine(t, localiam.Config{TokenTTL: time.Hour})
	e := svc.(api.EIAMService)
	creds := registerMachine(t, e, ctx, "")
	login := func() error {
		_, err := e.LoginMachine(ctx, &api.MachineLoginRequest{
			ClientID: creds.Machine.ClientID, ClientSecret: creds.ClientSecret})
		return err
	}

	if _, err := e.RegisterAgent(ctx, &api.AgentRequest{
		MachineID: creds.Machine.ID, AIC: "1.2.156.44.220.1", AICType: api.AICTypeEntity,
		OntologyAIC: "1.2.156.44.0", Status: api.AICStatusPending}); err != nil {
		t.Fatalf("register: %v", err)
	}
	if err := login(); statusCodes(err) != 403 {
		t.Fatalf("pending agent login = %v, want 403", err)
	}
	if _, err := e.ResumeAgent(ctx, "1.2.156.44.220.1"); err != nil {
		t.Fatalf("resume: %v", err)
	}
	if err := login(); err != nil {
		t.Fatalf("registered agent login: %v", err)
	}
	if _, err := e.SuspendAgent(ctx, "1.2.156.44.220.1"); err != nil {
		t.Fatalf("suspend: %v", err)
	}
	if err := login(); statusCodes(err) != 403 {
		t.Fatalf("suspended agent login = %v, want 403", err)
	}
	if _, err := e.RevokeAgent(ctx, "1.2.156.44.220.1"); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if err := login(); statusCodes(err) != 403 {
		t.Fatalf("revoked agent login = %v, want 403", err)
	}
}

// TestLoginMachineAgentPrincipalType 挂 active 登记行升级主体类型（对齐
// Kotlin PrincipalType.AGENT——机器身份的带登记变体，仍落 machine 语义）：
// 登记行全部 registered → 签发/Verify 的 Principal.PrincipalType=agent；
// 无登记行 → machine（既有行为）；agent 会话的 Verify 分流走机器路径
// （不得漏到人类路径 identities.Get(client_id) → 404 → 401 断流）。
func TestLoginMachineAgentPrincipalType(t *testing.T) {
	ctx := context.Background()
	svc, _, _ := newMachineEngine(t, localiam.Config{TokenTTL: time.Hour})
	e := svc.(api.EIAMService)
	creds := registerMachine(t, e, ctx, "ag-bot")

	// 无登记行：machine（回归）。
	sess, err := e.LoginMachine(ctx, &api.MachineLoginRequest{
		ClientID: creds.Machine.ClientID, ClientSecret: creds.ClientSecret})
	if err != nil || sess.Principal.PrincipalType != api.PrincipalTypeMachine {
		t.Fatalf("plain machine principal type = %q, %v", sess.Principal.PrincipalType, err)
	}

	// 挂 registered 登记行：升级 agent。
	if _, err := e.RegisterAgent(ctx, &api.AgentRequest{
		MachineID: creds.Machine.ID, AIC: "1.2.156.44.300.1", AICType: api.AICTypeOntology}); err != nil {
		t.Fatalf("register agent: %v", err)
	}
	asess, err := e.LoginMachine(ctx, &api.MachineLoginRequest{
		ClientID: creds.Machine.ClientID, ClientSecret: creds.ClientSecret})
	if err != nil {
		t.Fatalf("agent login: %v", err)
	}
	if asess.Principal.PrincipalType != api.PrincipalTypeAgent {
		t.Fatalf("agent principal type = %q, want agent", asess.Principal.PrincipalType)
	}
	// Verify 分流命中机器路径：agent 会话不断流，ptype 还原 agent。
	p, err := svc.Verify(ctx, asess.Token)
	if err != nil {
		t.Fatalf("verify agent session leaked to human path: %v", err)
	}
	if p.PrincipalType != api.PrincipalTypeAgent || p.Identifier != creds.Machine.ClientID {
		t.Fatalf("verified agent principal = %+v", p)
	}

	// 登记行 suspend：登录门 403（fail-closed 不变），既有 agent 会话 Verify 仍机器分流。
	if _, err := e.SuspendAgent(ctx, "1.2.156.44.300.1"); err != nil {
		t.Fatalf("suspend agent: %v", err)
	}
	if _, err := e.LoginMachine(ctx, &api.MachineLoginRequest{
		ClientID: creds.Machine.ClientID, ClientSecret: creds.ClientSecret}); statusCodes(err) != 403 {
		t.Fatalf("suspended agent login = %v, want 403", err)
	}
	if _, err := svc.Verify(ctx, asess.Token); err != nil {
		t.Fatalf("verify existing agent session: %v", err)
	}
}

// TestMachineJWTModeAgentType jwt 载体：升级后的 ptype=agent 进 claims、
// Verify 读回 agent（机器分流对 agent 会话同样生效）。
func TestMachineJWTModeAgentType(t *testing.T) {
	ctx := context.Background()
	svc, _, _ := newMachineEngine(t, localiam.Config{
		TokenMode: localiam.TokenModeJWT, JWTSecret: "test-secret", TokenTTL: time.Hour})
	e := svc.(api.EIAMService)
	creds := registerMachine(t, e, ctx, "ag-jwt")
	if _, err := e.RegisterAgent(ctx, &api.AgentRequest{
		MachineID: creds.Machine.ID, AIC: "1.2.156.44.310.1", AICType: api.AICTypeEntity,
		OntologyAIC: "1.2.156.44.0"}); err != nil {
		t.Fatalf("register agent: %v", err)
	}
	sess, err := e.LoginMachine(ctx, &api.MachineLoginRequest{
		ClientID: creds.Machine.ClientID, ClientSecret: creds.ClientSecret})
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	if sess.Principal.PrincipalType != api.PrincipalTypeAgent {
		t.Fatalf("jwt agent principal type = %q", sess.Principal.PrincipalType)
	}
	p, err := svc.Verify(ctx, sess.Token)
	if err != nil || p.PrincipalType != api.PrincipalTypeAgent {
		t.Fatalf("jwt verify agent: %+v, %v", p, err)
	}
}

// TestMachineUnassembled 未装配机器域：管理面/登录面全 501。
func TestMachineUnassembled(t *testing.T) {
	ctx := context.Background()
	svc, _ := newEngine(t, newMachineDB(t), localiam.Config{})
	e := svc.(api.EIAMService)

	if _, err := e.RegisterMachine(ctx, &api.MachineRequest{DisplayName: "x"}); statusCodes(err) != 501 {
		t.Fatalf("register machine = %v, want 501", err)
	}
	if _, err := e.RotateMachineSecret(ctx, "x"); statusCodes(err) != 501 {
		t.Fatalf("rotate = %v, want 501", err)
	}
	if err := e.SetMachineStatus(ctx, "x", api.MachineStatusSuspended); statusCodes(err) != 501 {
		t.Fatalf("set status = %v, want 501", err)
	}
	if _, err := e.LoginMachine(ctx, &api.MachineLoginRequest{ClientID: "x", ClientSecret: "y"}); statusCodes(err) != 501 {
		t.Fatalf("login machine = %v, want 501", err)
	}
	if _, err := e.RegisterAgent(ctx, &api.AgentRequest{MachineID: "m", AIC: "1.2", AICType: api.AICTypeOntology}); statusCodes(err) != 501 {
		t.Fatalf("register agent = %v, want 501", err)
	}
	if _, err := e.GetAgentByAIC(ctx, "1.2"); statusCodes(err) != 501 {
		t.Fatalf("get agent = %v, want 501", err)
	}
	for _, fn := range []func(context.Context, string) (*api.AgentIdentity, error){
		e.SuspendAgent, e.ResumeAgent, e.RevokeAgent} {
		if _, err := fn(ctx, "1.2"); statusCodes(err) != 501 {
			t.Fatalf("agent transition unassembled = %v, want 501", err)
		}
	}
}

// TestMachineAssembledKernelRegression 装配机器域后人类路径零改动：普通注册/
// 登录/Verify 的 Principal 不含 machine 痕迹（ptype 空、tier/tenant/scope 空）。
func TestMachineAssembledKernelRegression(t *testing.T) {
	ctx := context.Background()
	svc, _, _ := newMachineEngine(t, localiam.Config{TokenTTL: time.Hour})
	e := svc.(api.EIAMService)
	registerMachine(t, e, ctx, "") // 机器面在，人类路径不受影响

	if _, err := svc.Register(ctx, &api.RegisterRequest{Identifier: "human", Password: "pass123"}); err != nil {
		t.Fatalf("register: %v", err)
	}
	sess, err := svc.Login(ctx, &api.LoginRequest{Identifier: "human", Password: "pass123"})
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	if sess.Principal.PrincipalType != "" || sess.Principal.Tier != "" ||
		sess.Principal.TenantCode != "" || sess.Principal.DataScope != "" {
		t.Fatalf("human principal polluted: %+v", sess.Principal)
	}
	p, err := svc.Verify(ctx, sess.Token)
	if err != nil || p.PrincipalType != "" {
		t.Fatalf("human verify: %+v, %v", p, err)
	}
}
