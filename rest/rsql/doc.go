// Package rsql 是 RSQL 文法引擎（承担 Kotlin 家族里三方 rsql-parser 库的层，
// REST 标准 §四.2；语料 testdata/rsql_conformance.json 与 Kotlin/TS 正本同一
// 份，341 例）。零第三方依赖，四层：
//
//   - grammar.go——文法与 AST：全量布尔树（==/!=/=in=/=out=/=gt=/=ge=/=lt=/=le=、
//     ==*x* contains、AND(;)、OR(,)、括号分组；护栏 4096/100 叶/8 层）+
//     ParseFilter 骨架子集（Kotlin RsqlFilters 逐字同构，fail-closed）+
//     ParseRawQuery 宽松 query 解析；
//   - field.go——字段描述符 FieldSpec/FieldKind（白名单 + 字面量类型）；
//   - compile.go——AST → 参数化 SQL 片段（Tree.SQL，gorm 形态）；
//   - predicate.go——AST → 内存谓词闭包（Tree.Predicate，无 DB 清单用）。
//
// 声明式组装（ListSpec/ParseQuery/ParseMemoryQuery/sort）在姊妹包 query；
// 分页信封在姊妹包 pagination；HTTP 错误体契约在根包与子包 problem。
package rsql
