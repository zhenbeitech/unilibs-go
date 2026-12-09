# unilibs-go 消费接入指南

> 本文是 unilibs-go 三 module（base / rest / iam）的消费方快速上手指南；
> 各 module 的能力细节见 [rest/README.md](rest/README.md) 与
> [iam/README.md](iam/README.md)。

## 一、总览：一句话接入模型

模块路径 `code.zhenbei.tech/unilibs/{base,rest,iam}`（vanity 域名已配置
`go-import` meta），标准 Go module 依赖，直接 `go get` 即可：

```bash
go get code.zhenbei.tech/unilibs/base
```

被依赖的 module 按版本从模块代理拉取；本地开发想跟工作区源码联调时，
用 Go 目录 replace 指向本地 clone（go.mod replace 或 go.work 均可）。

## 二、三个 module，按需取用

| module | 内容 |
|---|---|
| `code.zhenbei.tech/unilibs/base` | 通用基件：uuid、JSONB 值类型（JSONObject/JSONArray）、版本化迁移运行器（UpMigrations）、Module/Starter/Stopper 装配协议 |
| `code.zhenbei.tech/unilibs/rest` | REST 协议件全家桶，单 module 六包：根（trace/FlexTime/SnakeKeys）+ problem（唯一错误契约 RFC 9457）+ pagination（分页信封）+ rsql（RSQL 文法引擎）+ query（列表查询组装）+ edge（net/http 统一出口） |
| `code.zhenbei.tech/unilibs/iam` | IAM kit：api（冻结契约）+ local（Local IAM 内嵌引擎）+ contract（跨实现验收套件）；对接独立部署的 IAM 服务由业务方自实现 `api.Service`（kit 零 SDK 依赖） |

- 三 module **独立演进、独立打 tag**（`base/vX.Y.Z` / `rest/vX.Y.Z` / `iam/vX.Y.Z`），
  版本号互不绑定；**不必全要，按需取**。

## 三、项目内接入

### require 与钉版本

```bash
go get code.zhenbei.tech/unilibs/rest
```

- **钉版本**：tag（子目录 module 的 tag 形如 `rest/vX.Y.Z`，module 版本即
  `vX.Y.Z`）或伪版本均可，可复现可回退。
- **本地联调**：消费方 go.mod 加指向本地 clone 的 `replace`（调试用，不提交）。

### go.work 约定

消费方的 `go.work` **只聚合自家模块，不要 use 本仓**——外部目录进 use 块实测
不可靠（构建仍按版本解析）。

### 升级

- `go get code.zhenbei.tech/unilibs/<sub>@up`（或指定 tag）逐个升级；
- base / rest / iam **分开升**，只升有变更的。

## 四、陷阱速查

| # | 陷阱 | 正确做法 |
|---|---|---|
| 1 | 消费方 go.work `use` 本仓 | 只聚合自家模块（外部 use 实测不可靠；本地联调走 go.mod replace） |
| 2 | 记账表名用库缺省名 | `UpMigrations` 显式传宿主记账表名（如 `app_migrations`），多宿主共库防版本账暗中合并 |

## 五、发布侧备忘（消费方视角）

- tag 是**里程碑锚点**而非日常必需，日常依赖走 `@latest`/伪版本即可。
- 已发布 tag **永不挪动**；打新 tag 后伪版本自然锚定到它继续向前。
- 仓库门禁 `node scripts/gate.ts`（或 `npm run gate`）：逐 module `GOWORK=off`
  构建 + 全量测试，保证每个 module 可被消费方按版本拉取。

## 附：本指南未覆盖的深水区

- **iam 装配与能力面**（EIAM 扩展、MFA、审计与 PII、手机号静态加密、契约套件）：
  [iam/README.md](iam/README.md)。
- **rest 各能力面细节**（problem 码表分层、两级错误模型、分页/cursor 协议、
  RSQL 文法与护栏、query 声明式组装、edge 出口件）：[rest/README.md](rest/README.md)。
