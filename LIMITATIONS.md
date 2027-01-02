# Limitations

[All docs](docs/README.md) · [Architecture](ARCHITECTURE.md) · [Threat model](THREAT_MODEL.md) · [Verification report](VERIFICATION_REPORT.md)

TaintLoom is an experimental possible-flow analyzer. A witness describes how facts travel through an abstraction. It cannot establish that an execution will take that path.

## Semantic boundaries

| Area | Scope and impact |
| --- | --- |
| Coverage | `COMPLETE` applies to the supplied graph or the analyzed Go snapshot, supported subset and operator policy. It cannot certify safety. |
| Paths and calls | The graph and source analyses are path-insensitive. Go summaries are context-insensitive and instantiated at each call. Branches can contribute facts even if their conditions conflict. |
| Heap | Fields retain two levels of detail, excluding the `^` dereference prefix. Deeper paths use `*`. Maps and slices merge keys and indices under `[]`. Weak updates may retain extra facts. |
| Dynamic dispatch | RTA considers up to 16 targets. Empty or excessive target sets trigger `unsupported:dynamic_call` and conservative propagation from arguments to returns. |
| Globals | Package-level initializers and `init()` assignments can reach sinks. Changes to initialization invalidate the module cache. Arbitrary runtime ordering of mutable globals remains path-insensitive. |
| Policy | A mistaken sanitizer contract can hide a flow. Signature mismatches disable sanitization and cause incomplete coverage. |

## When coverage is incomplete

Reflection, `unsafe`, cgo, assembly, bodyless external functions, channels, goroutines, `recover()`, unresolved closure captures and unmodeled external calls fall outside the supported semantics. Work exhaustion, cancellation and output truncation can also affect coverage.

Check the [report](API_SPEC.md#reports) for reasons and diagnostics. Exit `3` takes precedence over finding count. The [walkthrough](docs/demo/README.md) includes an unresolved call with no findings.

## Platform and performance

- **Linux x86-64** is the supported CLI target. WSL2 with a Linux filesystem is suitable. Native Windows and macOS source analysis have no support claim.
- **Isolation** depends on read-only Bubblewrap with a separate network namespace or the `unshare` network fallback. See [the loader requirements](OPERATIONS.md#check-isolation) and the [explicit fallback behavior](API_SPEC.md#analyze-go).
- **Reuse** depends on the edit. Signature, import, file structure, line directive, closure, interface, global initializer and tight-budget changes can trigger full analysis. The [measured workload](BENCHMARKS.md) covers two kinds of leaf edits on a specific host. Storage on `/mnt/c` can add significant overhead.

## Evidence boundaries

The [evaluation](EVALUATION.md) uses synthetic examples, a finite graph corpus and targeted regressions. Fuzzing and the [13 mutation controls](VERIFICATION.md#mutation-controls) are bounded. The [dated report](VERIFICATION_REPORT.md) distinguishes local tests from CI race detection and documents correlated automated reviews. There was no independent external audit.

[Storage monitoring](OPERATIONS.md#storage-budget) measures usage without a kernel-enforced quota. That operational gap remains recorded as `HA-004`.
