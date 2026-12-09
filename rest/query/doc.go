package query

// 列表查询协议的声明式组装层（unilibs-kotlin/unilibs-query 的 Go 同构体，
// 协议口径正本 = unilibs-docs REST_API_STANDARD.md §四/§六）：资源声明
// ListSpec（selector/operator 双白名单 + q 命中列 + 排序白名单 + 默认排序），
// 两个编译门面——ParseQuery（→ 参数化 SQL，gorm 形态）与 ParseMemoryQuery
//（→ 内存谓词，无 DB 清单用）。零第三方依赖。
//
//   - sort：ParseSorts + SortSpec（selector 白名单，§四.6）；
//   - filter 的 RSQL 文法/AST/护栏/字面量转换在姊妹包 rsql（对齐 Kotlin
//     家族「三方 rsql-parser 库 + query 件」的分层），本包只做声明与组装；
//   - 取值集 RsqlValues 亦在 rsql；
//   - 分页信封与门面在姊妹包 pagination。
//
// 与 Kotlin unilibs-query 的形态映射：RsqlFilters 的 requireXxx 值校验助手
// 由声明式 rsql.FieldSpec{Kind, Ops} 取代（白名单在 spec 声明，不再手写
// 校验分支）。
//
// 错误口径：查询解析错误恒为请求侧 400 语义（错误文案与 Kotlin 正本逐字对齐），
// 例外是 spec 配置错误（IsSpecError 判别 → 500）。HTTP 错误体契约在子包
// problem/（R6 单一契约），出口装配在姊妹包 edge。
