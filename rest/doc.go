// Package rest 是 REST 协议件全家桶的根包（按 unilibs REST API 标准实现，
// 零第三方依赖）。同一 module 内按功能分六个包，单一版本单一 tag：
//
//   - 根包（trace.go/time.go/jsoncase.go/nilslices.go）——人人共用的 wire 基础件：
//     trace 接线 WithTraceID/TraceIDFromContext（§八.2；edge 入口注入，problem
//     信封的 trace_id/instance 由此读回）、宽松时间 FlexTime（§五.4，出网
//     naive 本地形态）、键名归一 SnakeKeys/CamelToSnake（§五.3）、nil 切片守卫
//     NilSlicePaths（§五.3/§六.4「集合字段恒为 []」）——错误类型零持有
//     （R6 起唯一错误契约在子包 problem；原 errors.go 的 APIError 适配层已随
//     2026-10-28 删除批清除，存量消费方同批迁移 problem.New/哨兵）；
//   - 子包 problem——**唯一错误契约**（R6，RFC 9457 problem+json，正本
//     §八.2/§八.10）：全部 HTTP 面错误响应恒 problem+json；Error/哨兵是域层
//     错误形态，标准码表含管理/通用/上游故障族，业务码装配期注册；
//   - 子包 pagination——分页协议件：offset 信封门面/计数/cursor
//     （§四.4/§四.5/§六.2/§六.3；ParsePageQuery 解析入口、cursor 唯一列
//     守卫与不透明编解码）；
//   - 子包 rsql——RSQL 文法引擎（对齐 Kotlin 家族三方 rsql-parser 的层）：
//     布尔树 AST（Tree）+ SQL 片段/内存谓词两种编译 + ParseFilter 骨架
//     （§四.2；字面量支持引号包裹形态）；
//   - 子包 query——列表查询协议的声明式组装（q/filter/sort，unilibs-kotlin/
//     unilibs-query 的 Go 同构体）：ListSpec/ParseQuery/ParseMemoryQuery/
//     KeysetWhere（cursor 分页的 keyset 谓词编译）/Describe（§四/§六/§十二.3）；
//   - 子包 edge——net/http 统一出口层（§八.1 唯一出口原则的库侧落点）：
//     trace 中间件、崩溃兜底 Recover、请求体绑定 ReadJSON、错误出口
//     WriteError（任意 error）/WriteProblem
//     （富上下文）、405/404 出口、Link 头注入与 X-Forwarded-* URL 重组
//     ——全部错误出口恒 problem+json（R6 单一契约）。只依赖 net/http，
//     gin 等框架适配壳由消费方持有。
//
// 依赖单向：query → rsql；其余包互不依赖，各自可独立 import。列表端点 =
// pagination（信封）+ query（过滤/排序组装，文法在 rsql）组合使用，出口装配
// 走 edge（gin 适配壳参照消费方形态）。
package rest
