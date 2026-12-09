package api

import (
	"context"
)

// MemberBatchService 是批量幂等建档扩展面（2026-10 docs-and-resolutions 批次）。
// 语义对齐 Kotlin SubjectRegistry.registerBatch（unilibs-iam-api subject 包）：
// 「批量幂等建档：逐条套用 register 语义，结果保持入参顺序」——单条语义即
// EnsureMember（其两级键解析 miss 才新建、命中即幂等并入回填的 get-or-create
// 正是 Kotlin register「任一标识命中即并入既有主体（created=false），全不命中
// 才新建（created=true）」的 kit 表达，词表 §5.5 幂等建档）。
//
// 接口满足形态沿用扩展接口纪律（EIAMService/MFAService 先例）：方法恒定义在
// *localiam.Engine 上——svc.(api.MemberBatchService) 类型断言对 local 工厂产物
// 恒成功，装配与否由方法运行时行为表达：租户三件套（TenantStore/MemberStore）
// 未装配 → ErrNotImplemented（501，与 EnsureMember 同款零值先例，不静默降级）。
// 远端模式不实现本接口（断言失败即缺席：远端侧 EnsureMember 已是逐条强一致
// 推送，批量编排由宿主循环调用单条面完成——kit 不代做批量推送事务）。
//
// 与公开注册面（Service.Register）的分工：Register 是公开自注册语义，标识
// 冲突 → ErrConflict（409，防枚举；与 Kotlin register 幂等并入的有意分歧，
// 见 iam/README「注册面 409 分歧」）；本面是管理/导入场景的服务端内部信任缝
// （建档为空口令摘要，Login 恒 401，须先 ResetPassword），宿主须以管理面
// 鉴权收口，不作公开自注册端点。
type MemberBatchService interface {
	// EnsureMemberBatch 批量幂等建档+挂租户：逐条独立套用 EnsureMember 语义
	//（详见 EIAMService.EnsureMember 契约——含可选 Identifiers 同批挂载与
	// 未装配 IdentifierStore 时携带 → 501 的口径），结果保持入参顺序。
	// 每条结果的 Created 标记身份行是否本次新建：true = 两级键解析 miss 后
	// Create 成功；false = 命中既有身份幂等并入（含并发撞唯一键重取转回填的
	// 收敛路径）。逐条独立执行、**非原子**：某条失败时此前各条已生效（错误
	// 如实上抛，不回滚、不静默跳过——对齐 Kotlin registerBatch 逐条套用语义）。
	// 空批/nil → 空结果（幂等，不报错）。
	EnsureMemberBatch(ctx context.Context, reqs []*EnsureMemberRequest) ([]*MemberBatchResult, error)
}

// MemberBatchResult 是 EnsureMemberBatch 的单条结果（对齐 Kotlin
// SubjectRegistration 的 (subject, created) 形状）。
type MemberBatchResult struct {
	// Member 是该条的成员关系行（EnsureMember 的返回形状）。
	Member *Member `json:"member"`
	// Created 标记身份行是否本条新建（false = 幂等并入既有身份）。
	Created bool `json:"created"`
}
