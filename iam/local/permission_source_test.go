package local_test

// 权限事实源 fail-closed 测试（对齐 Kotlin unilibs-iam PermissionSource 契约：
// 事实不可得 ≠ 无权限——事实源不可达时必须上抛，禁止返回空集冒充「确无权限」）：
// 角色存储故障与宿主 Resolver 故障两路都不得静默冻结空权限集进会话，
// Login/Verify/LoginMachine 一律传播 ErrPermissionSourceUnavailable（503）；
// 「无角色 → 空集」的合法判定语义不受影响（既有回归）。

import (
	"context"
	"errors"
	"testing"
	"time"

	api "code.zhenbei.tech/unilibs/iam/api"
	localiam "code.zhenbei.tech/unilibs/iam/local"
)

// failingRoles 是恒故障的角色存储（模拟角色表不可达）。
type failingRoles struct{}

func (failingRoles) ListRoleNames(context.Context, string) ([]string, error) {
	return nil, errors.New("role store unreachable")
}
func (failingRoles) SetRoleNames(context.Context, string, []string) error {
	return errors.New("role store unreachable")
}

// TestPermissionSourceRoleStoreFailure 角色存储故障：Login 上抛 503
// （errors.Is 命中哨兵），不得签发空码集会话。
func TestPermissionSourceRoleStoreFailure(t *testing.T) {
	ctx := context.Background()
	svc, _ := newEngine(t, newDB(t), localiam.Config{TokenTTL: time.Hour},
		localiam.WithRoles(failingRoles{}))
	if _, err := svc.Register(ctx, &api.RegisterRequest{
		Identifier: "u1", Password: "pass123"}); err != nil {
		t.Fatalf("register: %v", err)
	}
	_, err := svc.Login(ctx, &api.LoginRequest{Identifier: "u1", Password: "pass123"})
	if !errors.Is(err, api.ErrPermissionSourceUnavailable) {
		t.Fatalf("login with failing role store = %v, want ErrPermissionSourceUnavailable", err)
	}
	if statusCodes(err) != 503 {
		t.Fatalf("status = %d, want 503", statusCodes(err))
	}
}

// TestPermissionSourceResolverFailure 宿主 Resolver 故障：同样上抛不冻结空集；
// jwt 模式的 Verify 现解析路径（登录成功后源转坏）也上抛，而非回填空集。
func TestPermissionSourceResolverFailure(t *testing.T) {
	ctx := context.Background()
	broken := false
	resolver := func(context.Context, *api.Record) ([]string, error) {
		if broken {
			return nil, errors.New("permission source unreachable")
		}
		return nil, nil
	}
	svc, _ := newEngine(t, newDB(t), localiam.Config{TokenTTL: time.Hour},
		localiam.WithResolver(resolver))
	if _, err := svc.Register(ctx, &api.RegisterRequest{
		Identifier: "u2", Password: "pass123"}); err != nil {
		t.Fatalf("register: %v", err)
	}
	if _, err := svc.Login(ctx, &api.LoginRequest{Identifier: "u2", Password: "pass123"}); err != nil {
		t.Fatalf("login with healthy resolver: %v", err)
	}
	broken = true
	if _, err := svc.Login(ctx, &api.LoginRequest{Identifier: "u2", Password: "pass123"}); !errors.Is(err, api.ErrPermissionSourceUnavailable) {
		t.Fatalf("login with failing resolver = %v, want ErrPermissionSourceUnavailable", err)
	}

	// jwt 模式：令牌不带权限码，Verify 现解析——源故障上抛，不回填空集。
	jwtSvc, _ := newEngine(t, newDB(t), localiam.Config{
		TokenMode: localiam.TokenModeJWT, JWTSecret: "s", TokenTTL: time.Hour},
		localiam.WithResolver(resolver))
	if _, err := jwtSvc.Register(ctx, &api.RegisterRequest{
		Identifier: "u3", Password: "pass123"}); err != nil {
		t.Fatalf("register: %v", err)
	}
	broken = false
	sess, err := jwtSvc.Login(ctx, &api.LoginRequest{Identifier: "u3", Password: "pass123"})
	if err != nil {
		t.Fatalf("jwt login: %v", err)
	}
	broken = true
	if _, err := jwtSvc.Verify(ctx, sess.Token); !errors.Is(err, api.ErrPermissionSourceUnavailable) {
		t.Fatalf("jwt verify with failing resolver = %v, want ErrPermissionSourceUnavailable", err)
	}
}

// TestPermissionSourceMachineLoginFailure 机器路径同款：LoginMachine 的权限
// 解析失败上抛 503，不签发空码集机器会话。
func TestPermissionSourceMachineLoginFailure(t *testing.T) {
	ctx := context.Background()
	db := newMachineDB(t)
	svc, _ := newEngine(t, db, localiam.Config{TokenTTL: time.Hour},
		localiam.WithResolver(func(context.Context, *api.Record) ([]string, error) {
			return nil, errors.New("permission source unreachable")
		}),
		localiam.WithMachines(localiam.NewGormMachineStore(db), localiam.NewGormAgentStore(db)))
	e := svc.(api.EIAMService)
	creds, err := e.RegisterMachine(ctx, &api.MachineRequest{ClientID: "bot-1"})
	if err != nil {
		t.Fatalf("register machine: %v", err)
	}
	_, err = e.LoginMachine(ctx, &api.MachineLoginRequest{
		ClientID: creds.Machine.ClientID, ClientSecret: creds.ClientSecret})
	if !errors.Is(err, api.ErrPermissionSourceUnavailable) {
		t.Fatalf("machine login with failing resolver = %v, want ErrPermissionSourceUnavailable", err)
	}
}

// TestPermissionSourceEmptySetIsLegal 无角色 + 无 resolver 命中 = 合法空集：
// 正常登录（既有回归——空集是「确无任何权限」的合法判定，不受 fail-closed 影响）。
func TestPermissionSourceEmptySetIsLegal(t *testing.T) {
	ctx := context.Background()
	db := newDB(t)
	svc, _ := newEngine(t, db, localiam.Config{TokenTTL: time.Hour},
		localiam.WithRoles(localiam.NewGormRoleStore(db)))
	if _, err := svc.Register(ctx, &api.RegisterRequest{
		Identifier: "u4", Password: "pass123"}); err != nil {
		t.Fatalf("register: %v", err)
	}
	sess, err := svc.Login(ctx, &api.LoginRequest{Identifier: "u4", Password: "pass123"})
	if err != nil {
		t.Fatalf("login without roles: %v", err)
	}
	if sess.Principal.PermissionCodes == nil || len(sess.Principal.PermissionCodes) != 0 {
		t.Fatalf("codes = %v, want legal empty set", sess.Principal.PermissionCodes)
	}
}
