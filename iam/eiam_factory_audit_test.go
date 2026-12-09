package iam_test

// 审计与 PII 揭示批次的工厂装配测试：Deps 零值 = 不装配（方法面 501）；
// Deps.AuditSink / Deps.PiiRevealLogStore 注入即装配。svc.(api.AuditService)
// / svc.(api.PiiRevealService) 断言对工厂产物恒成功——装配与否由方法运行时
// 行为表达（与 EIAMService 同款纪律）。

import (
	"context"
	"testing"
	"time"

	iam "code.zhenbei.tech/unilibs/iam"
	api "code.zhenbei.tech/unilibs/iam/api"
	localiam "code.zhenbei.tech/unilibs/iam/local"
)

func TestFactoryAuditNotAssembledByDefault(t *testing.T) {
	ctx := context.Background()
	// 零值 Deps（只给 DB）：类型断言成功，但审计/PII 方法面未装配 → 501。
	svc, err := iam.New(iam.Config{}, iam.Deps{DB: newSQLite(t)})
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	a, ok := svc.(api.AuditService)
	if !ok {
		t.Fatalf("factory product %T does not expose api.AuditService", svc)
	}
	if err := a.RecordAudit(ctx, &api.AuditEvent{
		PrincipalRef: "p", Action: "a", OccurredAt: time.Now()}); api.StatusCode(err) != 501 {
		t.Fatalf("unassembled RecordAudit = %v, want 501", err)
	}
	p, ok := svc.(api.PiiRevealService)
	if !ok {
		t.Fatalf("factory product %T does not expose api.PiiRevealService", svc)
	}
	if _, err := p.RevealPii(ctx,
		&api.Principal{PermissionCodes: []string{api.PermissionCodePiiPhoneReveal}},
		&api.PiiRevealEvent{SubjectType: "STAFF", SubjectUUID: "s", Field: "phone_number"},
		"13800000000"); api.StatusCode(err) != 501 {
		t.Fatalf("unassembled RevealPii = %v, want 501", err)
	}
}

func TestFactoryAuditAssembledWithStores(t *testing.T) {
	ctx := context.Background()
	db := newSQLite(t)
	// AutoMigrate 需含审计两表（newSQLite 只建三表，就地补）。
	if err := db.AutoMigrate(&localiam.AuditLogModel{}, &localiam.PiiRevealLogModel{}); err != nil {
		t.Fatalf("migrate audit tables: %v", err)
	}
	sink := localiam.NewGormAuditSink(db)
	svc, err := iam.New(iam.Config{}, iam.Deps{
		DB:                db,
		AuditSink:         sink,
		PiiRevealLogStore: localiam.NewGormPiiRevealLogStore(db),
	})
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	// 审计面：经 Service 断言落一条，回读保真。
	if err := svc.(api.AuditService).RecordAudit(ctx, &api.AuditEvent{
		PrincipalRef: "factory-audit", Action: "factory.action",
		OccurredAt: time.Now().UTC()}); err != nil {
		t.Fatalf("RecordAudit: %v", err)
	}
	rows, err := sink.ListAll(ctx)
	if err != nil || len(rows) != 1 || rows[0].PrincipalRef != "factory-audit" {
		t.Fatalf("audit not persisted: rows=%d err=%v", len(rows), err)
	}
	// PII 面：判权通过即回传明文并留痕。
	viewer := &api.Principal{PermissionCodes: []string{api.PermissionCodePiiPhoneReveal}}
	viewer.ID = "v1"
	got, err := svc.(api.PiiRevealService).RevealPii(ctx, viewer,
		&api.PiiRevealEvent{SubjectType: "STAFF", SubjectUUID: "s1", Field: "phone_number"}, "13800000000")
	if err != nil || got != "13800000000" {
		t.Fatalf("RevealPii = %q, %v", got, err)
	}
	// 判权失败在装配后是 403（不是 501）：两语义经工厂装配同样分开。
	if _, err := svc.(api.PiiRevealService).RevealPii(ctx, &api.Principal{},
		&api.PiiRevealEvent{SubjectType: "STAFF", SubjectUUID: "s1", Field: "phone_number"}, "x"); api.StatusCode(err) != 403 {
		t.Fatalf("no-permission RevealPii = %v, want 403", err)
	}
}
