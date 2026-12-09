package local

// 审计与 PII 揭示的引擎方法面（2026-10 审计批次）：AuditSink /
// PiiRevealLogStore 均为可选装配（零值 = 不装配 → 501），登录/验签等既有
// 路径零改动。语义对齐 Kotlin unilibs-iam 的 LocalAuditSink（字段原样落库、
// 持久层异常如实上抛）与 DefaultPhoneRevealCapability（判权 403 不留痕、
// 留痕失败不阻断、明文原样回传）。

import (
	"context"
	"slices"

	api "code.zhenbei.tech/unilibs/iam/api"
)

// 编译期断言：方法恒定义在 *localiam.Engine 上（svc.(api.AuditService) /
// svc.(api.PiiRevealService) 断言对工厂产物恒成功；装配与否由方法运行时
// 行为表达——同 EIAMService 先例）。
var _ api.AuditService = (*Engine)(nil)
var _ api.PiiRevealService = (*Engine)(nil)

// RecordAudit 经引擎审计出口落一条事件（api.AuditService 契约）：未装配
// AuditSink → 501（角色治理类软依赖的同款先例，绝不静默降级）；装配时委托
// 出口 Record——契约条款（合法事件必须落库、不改写字段尤其 OccurredAt、
// 持久层异常如实上抛）见 api.AuditSink。
func (e *Engine) RecordAudit(ctx context.Context, event *api.AuditEvent) error {
	if e.auditSink == nil {
		return api.ErrNotImplemented
	}
	return e.auditSink.Record(ctx, event)
}

// piiRevealUnknownEndpoint 是 endpoint 缺省值（对齐 Kotlin
// DefaultPhoneRevealCapability 的 UNKNOWN 常量：无请求上下文时的降级形态）。
const piiRevealUnknownEndpoint = "unknown"

// piiRevealPathMax 是 path 列宽（超长截断防落库失败——留痕失败不阻断的
// 前置防线；对齐 Kotlin truncate(currentPath(), 512)）。
const piiRevealPathMax = 512

// RevealPii 全号揭示（api.PiiRevealService 契约）：校权 + 留痕 + 回传原值。
// 明文经调用方持有，能力不查询业务数据。
//
// 判权顺序（对齐 Kotlin DefaultPhoneRevealCapability：PermissionChecks.require
// 先于一切）：
//  1. 留痕存储未装配 → 501（能力缺席，与无权分开；调用方按
//     errors.Is(err, api.ErrNotImplemented) 判缺席后自行降级掩码展示）；
//  2. 查看人缺席或码集不含 api.PermissionCodePiiPhoneReveal → 403
//     （能力在位但无权，显式报错不伪装成掩码——伪装会让调用方误判成功）；
//  3. 事件缺必填（SubjectType/Field，Kotlin 侧为非空类型）→ 400。
//
// 留痕（append-only，不记被查看的原文值）：租户归属 event.Tenant 显式优先
// （平台超管跨租户查看必须显式传入），缺省回落查看人会话 TenantCode；
// endpoint（method/path）取 event 显式值，缺省 "unknown"；status 恒 200。
// 写失败不阻断：判权已通过的业务不被审计基础设施故障卡死，全号照常返回。
func (e *Engine) RevealPii(ctx context.Context, viewer *api.Principal, event *api.PiiRevealEvent, plaintext string) (string, error) {
	if e.piiRevealLogs == nil {
		return "", api.ErrNotImplemented
	}
	if !principalHasCode(viewer, api.PermissionCodePiiPhoneReveal) {
		return "", api.ErrForbidden
	}
	if event == nil || event.SubjectType == "" || event.Field == "" {
		return "", api.ErrBadRequest
	}
	tenantCode := ""
	if event.Tenant != nil {
		tenantCode = event.Tenant.Code
	} else if viewer != nil {
		tenantCode = viewer.TenantCode
	}
	method, path := event.HTTPMethod, event.Path
	if method == "" {
		method = piiRevealUnknownEndpoint
	}
	if path == "" {
		path = piiRevealUnknownEndpoint
	}
	if len(path) > piiRevealPathMax {
		path = path[:piiRevealPathMax]
	}
	viewerID := ""
	if viewer != nil {
		viewerID = viewer.ID
	}
	row := &api.PiiRevealLog{
		TenantCode:  tenantCode,
		IdentityID:  viewerID,
		SubjectType: event.SubjectType,
		SubjectUUID: event.SubjectUUID,
		Field:       event.Field,
		HTTPMethod:  method,
		Path:        path,
		Status:      200,
	}
	// 留痕失败不阻断（对齐 Kotlin 的 try/catch WARN：判权已通过的业务不被
	// 审计基础设施故障卡死）。本模块无日志门面且不引第三方，失败静默——
	// 宿主需要观测时可自备 api.PiiRevealLogStore 包一层记错。
	_ = e.piiRevealLogs.Append(ctx, row)
	return plaintext, nil
}

// principalHasCode 判查看人码集（对齐 Kotlin PermissionChecks.require：
// 无上下文或无码 → 拒绝）。码集是登录时冻结的展开结果（registry/resolver），
// super_admin 的展开已在冻结时完成。
func principalHasCode(p *api.Principal, code string) bool {
	if p == nil {
		return false
	}
	return slices.Contains(p.PermissionCodes, code)
}
