// Package base 是通用基件：uuid 生成、JSON/JSONB 值类型（Attribute/
// JSONObject/JSONArray）、版本化迁移运行器（UpMigrations，记账表名显式
// 入参）与 Module/Starter/Stopper 装配协议。零第三方依赖，任何层均可
// 安全依赖。REST 请求规范件（错误体/分页信封/RSQL 查询协议/宽松时间）
// 在姊妹 module code.zhenbei.tech/unilibs/rest。
package base

import "context"

// Module 是业务域的自描述装配协议：宿主的装配层按配置挑选模块，统一执行
// 迁移与启停。形态取 CoreDNS 清单挑模块 + Grafana 第一代服务自描述的最小
// 公倍数，与 fx.Module 同构，未来可平移到装配框架。
type Module interface {
	// Name 是域名：迁移记账表的 domain 键、装配层选装配置的取值。
	Name() string
	// Migrations 返回该域迁移集；Domain 必须等于 Name()，FS 为 nil 表示域无迁移。
	Migrations() MigrationSet
}

// Starter / Stopper 是可选能力接口（Dapr 式能力协商）：装配层以类型断言探测，
// 未实现者不参与启停编排。当前各域均为同步服务，暂无实现者，协议先到位。
type Starter interface{ Start(ctx context.Context) error }

type Stopper interface{ Stop(ctx context.Context) error }
