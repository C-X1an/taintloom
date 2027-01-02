# TaintLoom documentation

[Home](../README.md) · [Quick start](../README.md#quick-start) · [CLI reference](../API_SPEC.md) · [Limitations](../LIMITATIONS.md)

Start with the [Go walkthrough](demo/README.md). It follows one API token through a validator and into telemetry. Then change the input to see how an unresolved call changes the report.

## Using TaintLoom

| I want to… | Start here |
| --- | --- |
| Set up a Linux workspace | [Local setup, isolation and recovery](../OPERATIONS.md) |
| Read a finding | [Demo reports and witness paths](demo/README.md) |
| Write a policy or consume a report | [Commands, JSON contracts and SARIF](../API_SPEC.md) |
| Understand a coverage gap | [Supported Go subset and limits](../LIMITATIONS.md) |
| Review trust boundaries | [Threat model](../THREAT_MODEL.md) · [Security policy](../SECURITY.md) |

## Understanding the engine

[Architecture](../ARCHITECTURE.md) · [Decision records](../DECISIONS.md) · [Product requirements](../PRD.md) · [Technical references](references.md)

| Source | Responsibility |
| --- | --- |
| [`cmd/taintloom`](../cmd/taintloom) | Dispatch commands, validate flags and return exit codes |
| [`internal/frontend`](../internal/frontend) | Snapshot the module, load packages offline and build typed SSA |
| [`internal/policy`](../internal/policy) | Match exact symbols, argument positions and return values |
| [`internal/summary`](../internal/summary) | Track values across functions, heap fields and recursive calls |
| [`internal/flow`](../internal/flow) | Find deterministic shortest paths in explicit graphs |
| [`internal/incremental`](../internal/incremental) | Verify cached summaries and invalidate affected callers |
| [`internal/report`](../internal/report) | Render bounded JSON, SARIF and static HTML |

## Checking the evidence

- **What did we measure?** Read the [benchmark results](../BENCHMARKS.md), [evaluation methods](../EVALUATION.md) and [recorded checks](../VERIFICATION_REPORT.md).
- **What do the results support?** Match [claims to evidence](../CLAIMS_EVIDENCE.md) and the [28 locked acceptance criteria](../ACCEPTANCE_SPEC.md).
- **How can I repeat a check?** Follow the [verification guide](../VERIFICATION.md) or inspect the [latest workflow runs](https://github.com/C-X1an/taintloom/actions/workflows/verify.yml).

## Working on the project

[Contributing](../CONTRIBUTING.md) · [Dependencies](../DEPENDENCIES.md) · [Release checklist](../PUBLICATION.md) · [License](../LICENSE) · [Notices](../NOTICE)
