# Dependencies and notices

[All docs](docs/README.md) · [Setup](OPERATIONS.md) · [Verification](VERIFICATION.md) · [Third-party notices](NOTICE)

The CLI runs locally. Dependency preparation needs a trusted download step. Analysis uses pre-resolved dependencies and runs offline by default.

## Go modules

[`go.mod`](go.mod) declares the module versions and [`go.sum`](go.sum) records checksums. The [graph package](internal/flow) uses only the standard library.

| Module | Pin | Role |
| --- | --- | --- |
| `golang.org/x/tools` | `v0.54.0` | Package loading, SSA and rapid type analysis |
| `golang.org/x/mod` | `v0.44.0` | Module file parsing and replacement checks |
| `golang.org/x/sync` | `v0.25.0` | Indirect dependency of x/tools |

Go and these modules retain their upstream BSD-style licenses. The [December 2026 scan](VERIFICATION_REPORT.md) used x/tools `v0.53.0` and the 2026-12-04 vulnerability database. Check the [current workflow](https://github.com/C-X1an/taintloom/actions/workflows/verify.yml) for newer results.

## Build and verification tools

| Tool | Version or source | Purpose |
| --- | --- | --- |
| Go | [1.27.4](.go-version) | Build and verification. The language version in `go.mod` is 1.26.0. |
| Python | 3.11+ · PSF license | Standard-library scripts for tests, demos, evidence and benchmarks |
| Git and GNU Make | System packages · GPLv2 and GPLv3 | Version identity and build targets |
| Bubblewrap or `unshare` | Linux system packages | [Network isolation](OPERATIONS.md#check-isolation) for source loading |
| `govulncheck` | `v1.10.0` · Go BSD-style license | Online vulnerability check with `make security-online` |

The [workflow](.github/workflows/verify.yml) pins [checkout](https://github.com/actions/checkout/commit/3d3c42e5aac5ba805825da76410c181273ba90b1) and [setup-go](https://github.com/actions/setup-go/commit/d8cbb8045d7f43706b9177cceb36c1f91a6644d5) by commit. Both use the MIT license. CI grants read-only repository access, disables persisted checkout credentials and disables the setup-go cache.

## SARIF schema

The [offline validator](scripts/validate_sarif.py) uses the [unmodified OASIS SARIF 2.1.0 Errata 01 schema](spec/sarif-schema-2.1.0.json). The [original schema](https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json) retains the OASIS Open copyright and IPR terms in [NOTICE](NOTICE).

The pinned SHA-256 digest is `c3b4bb2d6093897483348925aaa73af03b3e3f4bd4ca38cef26dcb4212a2682e`.
