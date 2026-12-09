# unilibs-go

> Part of the [unilibs](https://github.com/zhenbeitech) family.

Shared Go infrastructure libraries for the zhenbei ecosystem — business-agnostic
building blocks, packaged as three independent Go modules.

- `base` and `rest` have **zero third-party dependencies**; `iam` keeps its
  third-party footprint minimal (GORM, golang-jwt/v5, golang.org/x/crypto).
- The three modules **never depend on each other**: `iam` must not import
  `base`/`rest`, and `base` and `rest` do not import each other.

## Modules

| Module | Import path | Contents |
|---|---|---|
| [base](base/) | `code.zhenbei.tech/unilibs/base` | uuid, JSONB value types (`JSONObject`/`JSONArray`), versioned migration runner (`UpMigrations`), Module/Starter/Stopper wiring protocol |
| [rest](rest/) | `code.zhenbei.tech/unilibs/rest` | REST protocol toolkit, one module with six packages: root (trace / `FlexTime` / `SnakeKeys`), problem (the single error contract — RFC 9457 problem+json), pagination, rsql (RSQL grammar engine), query (declarative list-query assembly), edge (net/http egress layer) |
| [iam](iam/) | `code.zhenbei.tech/unilibs/iam` | IAM kit: `api` (frozen contract) + `local` (embedded Local IAM engine: bcrypt credentials, opaque-token or JWT sessions, permission codes, tenants, orgs, machine identities, TOTP MFA, audit, PII reveal, phone-column encryption) + `contract` (cross-implementation acceptance suites) |

Each module evolves and is tagged independently (`base/vX.Y.Z`, `rest/vX.Y.Z`,
`iam/vX.Y.Z`); versions are not coupled. Take only what you need. See
[INTEGRATION.md](INTEGRATION.md) (Chinese) for the consumer integration guide,
[rest/README.md](rest/README.md) and [iam/README.md](iam/README.md) for
per-module capability documentation.

## Requirements

- Go per the `go` directive in each module's `go.mod` (currently Go 1.27+).
- Node >= 22.18 only for the development gate script (TypeScript is executed
  natively by Node — no build step, no npm dependencies).

## Quick start

```bash
go get code.zhenbei.tech/unilibs/base
```

```go
import "code.zhenbei.tech/unilibs/base"
```

The vanity domain serves the standard `go-import` meta tag, so plain `go get`
works. For local development across repositories, point a `replace` directive
(or `go.work`) at a local clone of this repository.

## Development

The gate builds and runs the full test suite per module with `GOWORK=off`,
proving that every module stands alone as a versioned dependency:

```bash
node scripts/gate.ts               # all modules
MODULE=rest node scripts/gate.ts   # a single module
npm run gate                       # same as node scripts/gate.ts
```

Releases tag all three modules at once (`base/vX.Y.Z`, `rest/vX.Y.Z`,
`iam/vX.Y.Z`) via `node scripts/release.ts vX.Y.Z` (or `npm run tag -- vX.Y.Z`).
Published tags are immutable.

## License

[Apache License 2.0](LICENSE).
