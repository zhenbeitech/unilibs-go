package iam_test

// EIAM 批次四（机器身份与 AI Agent）工厂装配测试：Deps.MachineStore+
// AgentIdentityStore 同批非 nil → 激活 localiam.WithMachines；零值 = 不装配
//（机器面 501），人类路径零改动（DESIGN-EIAM §2.7/§4.1）。

import (
	"context"
	"testing"

	iam "code.zhenbei.tech/unilibs/iam"
	api "code.zhenbei.tech/unilibs/iam/api"
	localiam "code.zhenbei.tech/unilibs/iam/local"
)

func TestFactoryMachineAssembled(t *testing.T) {
	ctx := context.Background()
	db := newSQLite(t)
	if err := db.AutoMigrate(&localiam.MachineModel{}, &localiam.AgentModel{}); err != nil {
		t.Fatalf("migrate machine tables: %v", err)
	}
	svc, err := iam.New(iam.Config{}, iam.Deps{
		DB:                 db,
		MachineStore:       localiam.NewGormMachineStore(db),
		AgentIdentityStore: localiam.NewGormAgentStore(db),
	})
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	e, ok := svc.(api.EIAMService)
	if !ok {
		t.Fatalf("factory product %T does not expose api.EIAMService", svc)
	}
	creds, err := e.RegisterMachine(ctx, &api.MachineRequest{DisplayName: "bot"})
	if err != nil || creds.Machine == nil {
		t.Fatalf("register machine: %+v, %v", creds, err)
	}
	sess, err := e.LoginMachine(ctx, &api.MachineLoginRequest{
		ClientID: creds.Machine.ClientID, ClientSecret: creds.ClientSecret})
	if err != nil || sess.Principal.PrincipalType != api.PrincipalTypeMachine {
		t.Fatalf("login machine: %+v, %v", sess, err)
	}
	if p, err := svc.Verify(ctx, sess.Token); err != nil || p.PrincipalType != api.PrincipalTypeMachine {
		t.Fatalf("verify machine session: %+v, %v", p, err)
	}
}

func TestFactoryMachineZeroValue(t *testing.T) {
	ctx := context.Background()
	svc, err := iam.New(iam.Config{}, iam.Deps{DB: newSQLite(t)})
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	e, ok := svc.(api.EIAMService)
	if !ok {
		t.Fatalf("factory product %T does not expose api.EIAMService", svc)
	}
	if _, err := e.RegisterMachine(ctx, &api.MachineRequest{DisplayName: "x"}); api.StatusCode(err) != 501 {
		t.Fatalf("unassembled RegisterMachine = %v, want 501", err)
	}
	if _, err := e.LoginMachine(ctx, &api.MachineLoginRequest{ClientID: "x", ClientSecret: "y"}); api.StatusCode(err) != 501 {
		t.Fatalf("unassembled LoginMachine = %v, want 501", err)
	}
	if _, err := e.RegisterAgent(ctx, &api.AgentRequest{MachineID: "m", AIC: "1.2", AICType: api.AICTypeOntology}); api.StatusCode(err) != 501 {
		t.Fatalf("unassembled RegisterAgent = %v, want 501", err)
	}
	// 单独只给一个机器域 store 不装配（成对约束）。
	db := newSQLite(t)
	if err := db.AutoMigrate(&localiam.MachineModel{}, &localiam.AgentModel{}); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	svc2, err := iam.New(iam.Config{}, iam.Deps{
		DB:           db,
		MachineStore: localiam.NewGormMachineStore(db), // AgentIdentityStore 缺席
	})
	if err != nil {
		t.Fatalf("new half: %v", err)
	}
	e2 := svc2.(api.EIAMService)
	if _, err := e2.RegisterMachine(ctx, &api.MachineRequest{DisplayName: "x"}); api.StatusCode(err) != 501 {
		t.Fatalf("half-assembled machine domain = %v, want 501", err)
	}
}
