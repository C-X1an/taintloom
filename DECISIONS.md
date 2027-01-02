# Architecture decisions

[All docs](docs/README.md) · [Architecture](ARCHITECTURE.md) · [Requirements](PRD.md) · [References](docs/references.md)

The original records capture the constraints at the time of each decision. For current build requirements, use [local setup](OPERATIONS.md). For measured results, use the [verification report](VERIFICATION_REPORT.md).

| Record | Decision | Why it matters |
| --- | --- | --- |
| [001](docs/adr/001.md) | One local CLI | Analysis and static reports work without a service. |
| [002](docs/adr/002.md) | Reuse Go SSA and maintain the solver here | Typed operands come from the Go toolchain ecosystem. The solver can be checked independently. |
| [003](docs/adr/003.md) | Expose incomplete coverage | Unsupported behavior stays visible when there are zero findings. |
| [004](docs/adr/004.md) | Invalidate across deleted dependencies | A removed call can change a caller's summary. |
| [005](docs/adr/005.md) | Keep execution deterministic | No runtime language model or remote inference is required. |
| [006](docs/adr/006.md) | Separate public files from private work | Public examples and evidence require explicit review. |
| [007](docs/adr/007.md) | Separate compiler compatibility from release verification | Historical runs on older compilers cannot satisfy the pinned toolchain gate. |
| [008](docs/adr/008.md) | Use context-insensitive summaries | Bounded reusable effects trade precision for a smaller analysis state. |
