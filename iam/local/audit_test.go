package local_test

// 审计与 PII 揭示批次测试（2026-10）：对齐 Kotlin unilibs-iam 的
// AuditSinkContract（TCK）三用例 + LocalAuditSink/DefaultPhoneRevealCapability
// 的实现语义（字段原样落库不改写、occurredAt 事件自带、判权 403 不留痕、
// 留痕失败不阻断、明文原样回传）。复用 engine_test.go 的 newEngine/statusCodes
// 助手（同包），不改动既有测试文件。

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

// newAuditDB 在内核三表之外补审计两表（sqlite 经 AutoMigrate）。
func newAuditDB(t *testing.T) *gorm.DB {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	if err := db.AutoMigrate(&localiam.IdentityModel{}, &localiam.SessionModel{},
		&localiam.RoleAssignmentModel{}, &localiam.AuditLogModel{}, &localiam.PiiRevealLogModel{}); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return db
}

// ---- AuditSink 契约（对齐 Kotlin AuditSinkContract TCK）----

// TestAuditSinkRecordAcceptsWellFormedEvent：全量六字段事件必须落盘，
// principal 与 action 保真（TCK recordAcceptsWellFormedEvent）。
func TestAuditSinkRecordAcceptsWellFormedEvent(t *testing.T) {
	ctx := context.Background()
	sink := localiam.NewGormAuditSink(newAuditDB(t))
	principal := "tck-principal-1"
	action := "tck.full-1"
	err := sink.Record(ctx, &api.AuditEvent{
		PrincipalRef: principal,
		Tenant:       &api.TenantRef{ID: "t-uuid", Code: "acme", Name: "Acme"},
		Action:       action,
		TargetRef:    "tck-target-1",
		OccurredAt:   time.Now().UTC().Truncate(time.Microsecond),
		Detail:       "TCK 全量事件",
	})
	if err != nil {
		t.Fatalf("record well-formed event: %v", err)
	}
	rows, err := sink.ListAll(ctx)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	found := false
	for _, r := range rows {
		if r.PrincipalRef == principal && r.Action == action {
			found = true
			if r.TenantUUID != "t-uuid" || r.TenantCode != "acme" {
				t.Fatalf("tenant projection: uuid=%q code=%q", r.TenantUUID, r.TenantCode)
			}
			if r.TargetRef != "tck-target-1" || r.Detail != "TCK 全量事件" {
				t.Fatalf("fields not preserved: %+v", r)
			}
		}
	}
	if !found {
		t.Fatalf("event not captured (principal/action 保真失败): %+v", rows)
	}
}

// TestAuditSinkRecordToleratesMinimalEvent：最小事件（tenant/target/detail
// 缺省）必须被接受——审计不可因信息少而拒绝留痕（TCK recordToleratesMinimalEvent）。
func TestAuditSinkRecordToleratesMinimalEvent(t *testing.T) {
	ctx := context.Background()
	sink := localiam.NewGormAuditSink(newAuditDB(t))
	err := sink.Record(ctx, &api.AuditEvent{
		PrincipalRef: "tck-minimal-1",
		Action:       "tck.minimal-1",
		OccurredAt:   time.Now().UTC(),
	})
	if err != nil {
		t.Fatalf("minimal event must be accepted: %v", err)
	}
	rows, err := sink.ListAll(ctx)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(rows) != 1 || rows[0].TenantUUID != "" || rows[0].TenantCode != "" ||
		rows[0].TargetRef != "" || rows[0].Detail != "" {
		t.Fatalf("minimal row shape: %+v", rows)
	}
}

// TestAuditSinkRecordPreservesOrder：写入顺序必须保持（先 1 后 2，留痕纪律；
// TCK recordPreservesOrder——读面按写入序回放）。
func TestAuditSinkRecordPreservesOrder(t *testing.T) {
	ctx := context.Background()
	sink := localiam.NewGormAuditSink(newAuditDB(t))
	first, second := "tck.first-1", "tck.second-1"
	for _, ev := range []*api.AuditEvent{
		{PrincipalRef: "tck-p1", Action: first, OccurredAt: time.Now().UTC()},
		{PrincipalRef: "tck-p2", Action: second, OccurredAt: time.Now().UTC()},
	} {
		if err := sink.Record(ctx, ev); err != nil {
			t.Fatalf("record: %v", err)
		}
	}
	rows, err := sink.ListAll(ctx)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	var actions []string
	for _, r := range rows {
		actions = append(actions, r.Action)
	}
	idx := func(a string) int {
		for i, got := range actions {
			if got == a {
				return i
			}
		}
		return -1
	}
	if idx(first) < 0 || idx(second) < 0 {
		t.Fatalf("events not captured: %v", actions)
	}
	if idx(first) >= idx(second) {
		t.Fatalf("write order not preserved: %v", actions)
	}
}

// TestAuditSinkDoesNotRewriteEventFields：record 后调用方对象不被改写
// （入参事件不可变；实现的富化不得反写调用方对象）。
func TestAuditSinkDoesNotRewriteEventFields(t *testing.T) {
	ctx := context.Background()
	sink := localiam.NewGormAuditSink(newAuditDB(t))
	occurred := time.Date(2026, 10, 7, 12, 0, 0, 0, time.UTC)
	ev := &api.AuditEvent{
		PrincipalRef: "tck-readonly",
		Tenant:       &api.TenantRef{ID: "u1", Code: "c1"},
		Action:       "tck.immutable",
		TargetRef:    "target-1",
		OccurredAt:   occurred,
		Detail:       "原始明细",
	}
	if err := sink.Record(ctx, ev); err != nil {
		t.Fatalf("record: %v", err)
	}
	if ev.PrincipalRef != "tck-readonly" || ev.Action != "tck.immutable" ||
		ev.TargetRef != "target-1" || ev.Detail != "原始明细" {
		t.Fatalf("caller event mutated: %+v", ev)
	}
	if !ev.OccurredAt.Equal(occurred) {
		t.Fatalf("occurred_at rewritten: %v ≠ %v", ev.OccurredAt, occurred)
	}
	if ev.Tenant.ID != "u1" || ev.Tenant.Code != "c1" {
		t.Fatalf("tenant ref mutated: %+v", ev.Tenant)
	}
}

// TestAuditSinkOccurredAtIsCallerProvided：occurred_at 落库 = 事件自带时刻，
// 不是入库时钟（实现不得静默改写）。
func TestAuditSinkOccurredAtIsCallerProvided(t *testing.T) {
	ctx := context.Background()
	sink := localiam.NewGormAuditSink(newAuditDB(t))
	occurred := time.Now().UTC().Add(-24 * time.Hour).Truncate(time.Microsecond)
	if err := sink.Record(ctx, &api.AuditEvent{
		PrincipalRef: "tck-clock", Action: "tck.clock", OccurredAt: occurred,
	}); err != nil {
		t.Fatalf("record: %v", err)
	}
	rows, err := sink.ListAll(ctx)
	if err != nil || len(rows) != 1 {
		t.Fatalf("list: rows=%d err=%v", len(rows), err)
	}
	if !rows[0].OccurredAt.Equal(occurred) {
		t.Fatalf("occurred_at = %v, want caller-provided %v", rows[0].OccurredAt, occurred)
	}
	if !rows[0].CreatedAt.After(rows[0].OccurredAt) {
		t.Fatalf("occurred_at looks like ingest clock: occurred=%v created=%v",
			rows[0].OccurredAt, rows[0].CreatedAt)
	}
}

// TestAuditSinkRejectsMissingRequiredFields：缺必填（Kotlin 侧为非空类型，
// Go 运行时补位校验）→ 400 拒绝；合法事件才必须落库。
func TestAuditSinkRejectsMissingRequiredFields(t *testing.T) {
	ctx := context.Background()
	sink := localiam.NewGormAuditSink(newAuditDB(t))
	cases := map[string]*api.AuditEvent{
		"nil event":      nil,
		"no principal":   {Action: "a", OccurredAt: time.Now()},
		"no action":      {PrincipalRef: "p", OccurredAt: time.Now()},
		"no occurred_at": {PrincipalRef: "p", Action: "a"},
	}
	for name, ev := range cases {
		if err := sink.Record(ctx, ev); statusCodes(err) != 400 {
			t.Fatalf("%s: err = %v, want 400", name, err)
		}
	}
	if rows, err := sink.ListAll(ctx); err != nil || len(rows) != 0 {
		t.Fatalf("rejected events must not persist: rows=%d err=%v", len(rows), err)
	}
}

// ---- 引擎审计扩展面（AuditService.RecordAudit）----

// TestEngineRecordAuditNotImplementedWithoutSink：未装配 AuditSink → 501
// （绝不静默降级；与 AssignRoles 未装角色存储同款先例）。
func TestEngineRecordAuditNotImplementedWithoutSink(t *testing.T) {
	ctx := context.Background()
	svc, _ := newEngine(t, newAuditDB(t), localiam.Config{})
	a, ok := svc.(api.AuditService)
	if !ok {
		t.Fatalf("engine %T does not expose api.AuditService", svc)
	}
	err := a.RecordAudit(ctx, &api.AuditEvent{
		PrincipalRef: "p", Action: "a", OccurredAt: time.Now()})
	if statusCodes(err) != 501 {
		t.Fatalf("unassembled RecordAudit = %v, want 501", err)
	}
}

// TestEngineRecordAuditDelegates：装配后 RecordAudit 委托 sink 落库可查。
func TestEngineRecordAuditDelegates(t *testing.T) {
	ctx := context.Background()
	db := newAuditDB(t)
	sink := localiam.NewGormAuditSink(db)
	svc, _ := newEngine(t, db, localiam.Config{}, localiam.WithAuditSink(sink))
	a := svc.(api.AuditService)
	if err := a.RecordAudit(ctx, &api.AuditEvent{
		PrincipalRef: "via-engine", Action: "engine.audit", OccurredAt: time.Now().UTC()}); err != nil {
		t.Fatalf("RecordAudit: %v", err)
	}
	rows, err := sink.ListAll(ctx)
	if err != nil || len(rows) != 1 || rows[0].PrincipalRef != "via-engine" {
		t.Fatalf("delegated event not persisted: rows=%d err=%v", len(rows), err)
	}
}

// ---- PII 揭示能力面（PiiRevealService.RevealPii）----

// piiViewer 构造带权限码的查看人主体。
func piiViewer(codes ...string) *api.Principal {
	return &api.Principal{PermissionCodes: codes}
}

// TestRevealPiiNotImplementedWithoutStore：留痕存储未装配 → 501（能力缺席），
// 与「在位无权 403」语义分开。
func TestRevealPiiNotImplementedWithoutStore(t *testing.T) {
	ctx := context.Background()
	svc, _ := newEngine(t, newAuditDB(t), localiam.Config{})
	p, ok := svc.(api.PiiRevealService)
	if !ok {
		t.Fatalf("engine %T does not expose api.PiiRevealService", svc)
	}
	_, err := p.RevealPii(ctx, piiViewer(api.PermissionCodePiiPhoneReveal),
		&api.PiiRevealEvent{SubjectType: "STAFF", SubjectUUID: "s1", Field: "phone_number"}, "13800000000")
	if statusCodes(err) != 501 {
		t.Fatalf("unassembled RevealPii = %v, want 501", err)
	}
}

// TestRevealPiiForbiddenWithoutPermission：能力在位但查看人缺席/无码 → 403
// （对齐 Kotlin PermissionChecks.require：无上下文或无码 → 403），且拒绝访问
// 不写留痕（不产生「看了」事实）。
func TestRevealPiiForbiddenWithoutPermission(t *testing.T) {
	ctx := context.Background()
	db := newAuditDB(t)
	logs := localiam.NewGormPiiRevealLogStore(db)
	svc, _ := newEngine(t, db, localiam.Config{}, localiam.WithPiiRevealLogs(logs))
	p := svc.(api.PiiRevealService)
	event := &api.PiiRevealEvent{SubjectType: "STAFF", SubjectUUID: "s1", Field: "phone_number"}
	if _, err := p.RevealPii(ctx, nil, event, "13800000000"); statusCodes(err) != 403 {
		t.Fatalf("nil viewer RevealPii = %v, want 403", err)
	}
	if _, err := p.RevealPii(ctx, piiViewer("some.other:code"), event, "13800000000"); statusCodes(err) != 403 {
		t.Fatalf("no-permission RevealPii = %v, want 403", err)
	}
	if rows, err := logs.ListAll(ctx); err != nil || len(rows) != 0 {
		t.Fatalf("denied reveal must not audit: rows=%d err=%v", len(rows), err)
	}
}

// TestRevealPiiRejectsMalformedEvent：判权通过后 event 缺必填 → 400
// （SubjectType/Field 在 Kotlin 侧为非空类型）。
func TestRevealPiiRejectsMalformedEvent(t *testing.T) {
	ctx := context.Background()
	db := newAuditDB(t)
	logs := localiam.NewGormPiiRevealLogStore(db)
	svc, _ := newEngine(t, db, localiam.Config{}, localiam.WithPiiRevealLogs(logs))
	p := svc.(api.PiiRevealService)
	viewer := piiViewer(api.PermissionCodePiiPhoneReveal)
	for name, ev := range map[string]*api.PiiRevealEvent{
		"nil":        nil,
		"no subject": {Field: "phone_number"},
		"no field":   {SubjectType: "STAFF"},
	} {
		if _, err := p.RevealPii(ctx, viewer, ev, "138"); statusCodes(err) != 400 {
			t.Fatalf("%s: err = %v, want 400", name, err)
		}
	}
}

// TestRevealPiiHappyPathAuditsAndReturnsPlaintext：判权通过 → 留痕一行
// （append-only，不记原文）+ 明文原样回传（明文经调用方持有，能力不查询业务数据）。
func TestRevealPiiHappyPathAuditsAndReturnsPlaintext(t *testing.T) {
	ctx := context.Background()
	db := newAuditDB(t)
	logs := localiam.NewGormPiiRevealLogStore(db)
	svc, _ := newEngine(t, db, localiam.Config{}, localiam.WithPiiRevealLogs(logs))
	p := svc.(api.PiiRevealService)

	// 查看人携带租户上下文 + 判权码；event 未显式指定租户 → 回落查看人会话。
	viewer := piiViewer(api.PermissionCodePiiPhoneReveal)
	viewer.ID = "viewer-uuid"
	viewer.TenantCode = "acme"
	got, err := p.RevealPii(ctx, viewer,
		&api.PiiRevealEvent{SubjectType: "STAFF", SubjectUUID: "subj-1",
			Field: "phone_number", HTTPMethod: "GET", Path: "/api/staff/1"}, "13800000000")
	if err != nil || got != "13800000000" {
		t.Fatalf("RevealPii = %q, %v; want plaintext back", got, err)
	}
	rows, err := logs.ListAll(ctx)
	if err != nil || len(rows) != 1 {
		t.Fatalf("audit rows = %d err=%v, want 1", len(rows), err)
	}
	r := rows[0]
	if r.TenantCode != "acme" || r.IdentityID != "viewer-uuid" ||
		r.SubjectType != "STAFF" || r.SubjectUUID != "subj-1" || r.Field != "phone_number" ||
		r.HTTPMethod != "GET" || r.Path != "/api/staff/1" || r.Status != 200 {
		t.Fatalf("audit row shape: %+v", r)
	}
}

// TestRevealPiiExplicitTenantWins：event 显式租户优先于查看人会话
// （平台超管跨租户查看必须显式传入，否则按租户检索留痕会漏行）。
func TestRevealPiiExplicitTenantWins(t *testing.T) {
	ctx := context.Background()
	db := newAuditDB(t)
	logs := localiam.NewGormPiiRevealLogStore(db)
	svc, _ := newEngine(t, db, localiam.Config{}, localiam.WithPiiRevealLogs(logs))
	p := svc.(api.PiiRevealService)
	viewer := piiViewer(api.PermissionCodePiiPhoneReveal)
	viewer.ID = "platform-admin"
	viewer.TenantCode = ""
	if _, err := p.RevealPii(ctx, viewer,
		&api.PiiRevealEvent{SubjectType: "PLATFORM_ENTERPRISE", SubjectUUID: "ent-9",
			Field: "remark_mobiles", Tenant: &api.TenantRef{Code: "viewed-tenant"}}, "x"); err != nil {
		t.Fatalf("RevealPii: %v", err)
	}
	rows, _ := logs.ListAll(ctx)
	if len(rows) != 1 || rows[0].TenantCode != "viewed-tenant" {
		t.Fatalf("explicit tenant must win: %+v", rows)
	}
}

// TestRevealPiiEndpointDefaultsToUnknown：endpoint 缺省（HTTPMethod/Path 空）
// 落 "unknown"（对齐 Kotlin 无请求上下文时的降级值）。
func TestRevealPiiEndpointDefaultsToUnknown(t *testing.T) {
	ctx := context.Background()
	db := newAuditDB(t)
	logs := localiam.NewGormPiiRevealLogStore(db)
	svc, _ := newEngine(t, db, localiam.Config{}, localiam.WithPiiRevealLogs(logs))
	p := svc.(api.PiiRevealService)
	if _, err := p.RevealPii(ctx, piiViewer(api.PermissionCodePiiPhoneReveal),
		&api.PiiRevealEvent{SubjectType: "STAFF", SubjectUUID: "s", Field: "phone_number"}, "x"); err != nil {
		t.Fatalf("RevealPii: %v", err)
	}
	rows, _ := logs.ListAll(ctx)
	if len(rows) != 1 || rows[0].HTTPMethod != "unknown" || rows[0].Path != "unknown" {
		t.Fatalf("endpoint default: %+v", rows[0])
	}
}

// failingPiiLogStore 是留痕失败桩：Append 恒错。
type failingPiiLogStore struct{}

func (failingPiiLogStore) Append(context.Context, *api.PiiRevealLog) error {
	return errors.New("audit infra down")
}

// TestRevealPiiAppendFailureDoesNotBlock：留痕失败不阻断业务（判权已通过的
// 业务不被审计基础设施故障卡死），全号照常返回——对齐 Kotlin
// DefaultPhoneRevealCapability 的 try/catch WARN 语义。
func TestRevealPiiAppendFailureDoesNotBlock(t *testing.T) {
	ctx := context.Background()
	svc, _ := newEngine(t, newAuditDB(t), localiam.Config{},
		localiam.WithPiiRevealLogs(failingPiiLogStore{}))
	p := svc.(api.PiiRevealService)
	got, err := p.RevealPii(ctx, piiViewer(api.PermissionCodePiiPhoneReveal),
		&api.PiiRevealEvent{SubjectType: "STAFF", SubjectUUID: "s", Field: "phone_number"}, "13800000000")
	if err != nil || got != "13800000000" {
		t.Fatalf("append failure must not block: got=%q err=%v", got, err)
	}
}
