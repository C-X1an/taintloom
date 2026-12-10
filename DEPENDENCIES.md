# Dependency decisions

| Dependency | Pin / strategy | License | Purpose and alternatives | Security/maintenance/cost |
|---|---|---|---|---|
| Go | `1.27.4` (pinned in `.go-version`, `go.mod` `go 1.26.0`) | Go BSD-style | Single binary, standard library, SSA ecosystem | Verified on `go1.27.4 linux/amd64`; `govulncheck` clean |
| `golang.org/x/tools` | `v0.53.0` (verified in `go.sum`) | BSD-3-Clause | Typed Go package loading (`go/packages`), SSA (`go/ssa`), RTA (`go/callgraph/rta`) | Minimal official Go team library; `internal/flow` remains stdlib-only |
| `golang.org/x/mod` | `v0.43.0` (verified in `go.sum`) | BSD-3-Clause | Strict main-module `go.mod` parsing (`modfile.Parse`) for `replace` escape validation | Official Go team library |
| `golang.org/x/sync` | `v0.25.0` (indirect via `x/tools`, verified in `go.sum`) | BSD-3-Clause | Transitive dependency of `x/tools` | Official Go team library |
| Python | >=3.11 standard library | PSF | Independent oracle, evals, benchmarks, mutation, evidence & audit scripts | Zero pip dependencies required |
| Git / Make / `bubblewrap` (`bwrap`) / `unshare` | System tools | GPLv2 / GPLv3 / LGPL-2.0+ / util-linux | Version identity, task runner, Linux network namespace + read-only rootfs isolation (`bwrap --unshare-net` preferred, `unshare -r -n` fallback) | No repository hooks executed during analysis; `goModCache` mounted read-only under `bwrap` |
| `actions/checkout` | `3d3c42e5aac5ba805825da76410c181273ba90b1` (v7) | MIT | CI checkout | Read-only token, `persist-credentials: false` |
| `actions/setup-go` | `d8cbb8045d7f43706b9177cceb36c1f91a6644d5` (v7) | MIT | Pin Go 1.27.4 in CI | `cache: false` for clean reproducibility |
| `govulncheck` | `v1.10.0` (installed into owned tool dir / CI) | Go BSD-style | Vulnerability scan of built Go packages | Run via `make security-online`; 0 vulnerabilities observed (DB 2026-12-04) |
| OASIS SARIF v2.1.0 JSON Schema | Unmodified `spec/sarif-schema-2.1.0.json` (`https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json`, SHA-256 `c3b4bb2d6093897483348925aaa73af03b3e3f4bd4ca38cef26dcb4212a2682e`) | OASIS Open IPR Policy (Copyright © OASIS Open 2020–2023; unmodified redistribution permitted with notice; see `NOTICE`) | Offline schema validation of emitted SARIF v2.1.0 reports via stdlib Python (`scripts/validate_sarif.py`) | Pinned SHA-256 verified on every run; zero runtime/network dependency |

No database, broker, container daemon, JS framework, browser download, LLM runtime, or cloud account is required. Trusted dependency preparation downloads exact checksum-verified Go modules (`go.sum`); analysis itself runs strictly offline (`GOPROXY=off`, `GOSUMDB=off`, and Linux `bwrap --unshare-net` read-only rootfs / `unshare -r -n` network namespace isolation).
