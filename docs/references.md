# Technical references

[All docs](README.md) · [Architecture](../ARCHITECTURE.md) · [Current dependencies](../DEPENDENCIES.md)

The project recorded these design references on 8 December 2026. The identifiers match the original research citations. Current build pins live in the [module file](../go.mod) and [toolchain file](../.go-version).

## Data flow and Go analysis

| ID | Reference | Topic |
| --- | --- | --- |
| S11 | [CodeQL data flow](https://codeql.github.com/docs/writing-codeql-queries/about-data-flow-analysis/) | Data flow abstractions and limits |
| S12 | [CodeQL for Go](https://codeql.github.com/docs/codeql-language-guides/analyzing-data-flow-in-go/) | Go data flow |
| S13 | [Semgrep taint analysis](https://docs.semgrep.dev/writing-rules/data-flow/taint-mode/overview) | Sources, sinks and sanitizers |
| S16 | [Go analysis tools](https://github.com/awslabs/ar-go-tools) | Related work |
| S17 | [Go SSA](https://pkg.go.dev/golang.org/x/tools/go/ssa) | Typed program representation |
| S18 | [Go packages](https://pkg.go.dev/golang.org/x/tools/go/packages) | Loader and build tool boundaries |
| S19 | [Rapid type analysis](https://pkg.go.dev/golang.org/x/tools/go/callgraph/rta) | Call graph construction |

## Toolchain and reporting

| ID | Reference | Topic |
| --- | --- | --- |
| S20 | [x/tools v0.53.0](https://pkg.go.dev/golang.org/x/tools@v0.53.0) | Version used in the [dated report](../VERIFICATION_REPORT.md) |
| S21 | [Go downloads](https://go.dev/dl/) | Releases and checksums |
| S47 | [SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/sarif-v2.1.0-os.html) | Static analysis report format |
| S48 | [govulncheck](https://pkg.go.dev/golang.org/x/vuln/cmd/govulncheck) | Go vulnerability scanning |
