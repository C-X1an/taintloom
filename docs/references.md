# Technical references

These primary sources inform the design; they are not endorsements of TaintLoom. Accessed2026-12-08. Consult official updates before changing pinned dependencies.

| ID | Reference | Purpose |
|---|---|---|
| S11 | https://codeql.github.com/docs/writing-codeql-queries/about-data-flow-analysis/ | Dataflow abstractions and limits |
| S12 | https://codeql.github.com/docs/codeql-language-guides/analyzing-data-flow-in-go/ | Existing Go analysis |
| S13 | https://docs.semgrep.dev/writing-rules/data-flow/taint-mode/overview | Source/sink/sanitizer semantics |
| S16 | https://github.com/awslabs/ar-go-tools | Existing Go analysis tooling |
| S17 | https://pkg.go.dev/golang.org/x/tools/go/ssa | Planned typed SSA frontend |
| S18 | https://pkg.go.dev/golang.org/x/tools/go/packages | Loader/build-tool trust boundary |
| S19 | https://pkg.go.dev/golang.org/x/tools/go/callgraph/rta | Call-graph abstraction |
| S20 | https://pkg.go.dev/golang.org/x/tools@v0.53.0 | Specific planned release, not a latest claim |
| S21 | https://go.dev/dl/ | Release target and checksums |
| S47 | https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/sarif-v2.1.0-os.html | Planned SARIF2.1.0 contract |
| S48 | https://pkg.go.dev/golang.org/x/vuln/cmd/govulncheck | Required current vulnerability scan, not yet run |
