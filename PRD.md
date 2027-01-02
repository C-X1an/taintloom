# TaintLoom product requirements

[All docs](docs/README.md) · [Acceptance criteria](ACCEPTANCE_SPEC.md) · [Architecture](ARCHITECTURE.md) · [Results](VERIFICATION_REPORT.md)

> [!NOTE]
> These are the locked release targets. Read the [claims and evidence](CLAIMS_EVIDENCE.md) for measured behavior and [limitations](LIMITATIONS.md) for the supported scope.

## Thesis and user problem

Developers need to understand how untrusted or sensitive values can reach dangerous operations, and whether an edit actually changes that conclusion. Reports that silently omit unsupported behavior or retain stale cache facts are misleading. TaintLoom makes the semantic path, model assumptions and analysis coverage inspectable.

Primary users: Go backend engineers reviewing request-to-execution/SQL/network paths; agent-tool authors reviewing code that handles model/tool inputs; security engineers validating a narrow custom rule; reviewers studying analysis correctness. An AI agent can consume deterministic JSON but is neither trusted to define policy nor needed for correctness.

Jobs: identify a possible path; inspect the exact transfer steps; distinguish a modelled sanitizer from a name match; change a function; rerun incrementally; demonstrate equality against clean analysis; export a public-safe report. User stories: as a developer I can follow source-to-sink without reading an opaque score; as a reviewer I see unknown behavior beside findings; as an operator I can analyze offline; as an agent author I can read reports without granting write/execute privileges.

## Stable requirements

| ID | Requirement | Contract | Scope |
| --- | --- | --- | --- |
| FR-001 | Strict bounded IR ingestion | Reject malformed/ambiguous graphs; never execute input. | core |
| FR-002 | Finite labelled flow solver | Compute possible source-category-to-sink paths with category-specific sanitization. | core |
| FR-003 | Deterministic explanations | Canonical shortest abstract witness for each source/category/sink; stable order. | core |
| FR-004 | Go frontend | Load a bounded, trusted-dependency Go module, type-check and lower supported SSA without running target code. | full |
| FR-005 | Interprocedural summaries | Compose parameter/result/heap effects to SCC fixed point; handle supported recursive and interface calls. | full |
| FR-006 | Explicit unsupported semantics | Unknown calls, reflection, unsafe, cgo, build gaps and limits appear as incomplete diagnostics. | core/full |
| FR-007 | Deletion-safe incremental analysis | Invalidate old+new reverse dependencies and compare warm results with cold results. | full |
| FR-008 | Reviewable reports | Versioned JSON, SARIF and escaped accessible static HTML expose findings and coverage separately. | full |
| FR-009 | Policy/model management | Trusted JSON models match fully qualified symbols and argument/result positions; content digest in analysis identity. | full |
| NFR-001 | Determinism and portability | No timestamp/random order in semantic output; Linux x86-64 release support, portable kernel. | core/full |
| NFR-002 | Resource and storage bounds | Input/work/output/cache limits; project-owned total disk <=15,000,000,000 bytes. | core/full |
| NFR-003 | Reproducible public evidence | Source, fixtures, tests and scoped result metadata sufficient for reviewers to rerun. | full |
| SEC-001 | No target execution or network | Source ingestion cannot invoke module-defined drivers, code generation, tests or target binaries; loader network denied. | full |
| SEC-002 | No false assurance | COMPLETE means complete within declared model/snapshot, never vulnerability-free. | core/full |
| SEC-003 | Boundary validation | Bounded reads; reject duplicate JSON keys/unknown fields; no symlink/path escape through input/caches. | core/full |
| SEC-004 | Private/public separation | No secrets, user resume or private orchestration data in public git/history/releases. | full |
| REL-001 | Cancellation and partial result semantics | Budget/cancellation returns incomplete, never an empty safe result. | core |
| REL-002 | Cache recovery | Atomic publication; corrupt/version-mismatched cache discarded and recomputed; no stale PASS. | full |
| PERF-001 | Cold analysis target | TARGET: 100k-node/200k-edge/one-origin IR completes <=10s and peak RSS <=1GB on declared 2vCPU/4GB Linux host. | full |
| PERF-002 | Incremental target | TARGET: warm/cold median time ratio <=0.5 for specified 10%-leaf edits; exact semantic equality mandatory regardless of speed. | full |
| UX-001 | Usable demo | 30-second kernel and 2-/5-minute real-source flows; keyboard-readable findings, no external scripts/fonts. | full |

## Invariants

INV-1: adding a valid flow edge cannot remove a possible flow in the same fixed model (except an explicit model change).
INV-2: a sanitizer removes only its declared category, never unrelated categories.
INV-3: incomplete knowledge is not complete absence of findings.
INV-4: incremental and cold normalized results are identical for the same source, policy, environment and analysis version.
INV-5: no target program or repository hook is executed during ingestion.
INV-6: an explanation uses existing graph edges and does not cross a sanitizer for its category.
INV-7: only fully written, checksummed, matching-version cache objects are reusable.
INV-8: evidence and results never claim a measurement that did not run.

## Core scope versus release scope

Kernel milestone: JSON graph ingestion, bounded reachability, deterministic witnesses, unknown/budget/cancel states, differential tests and CLI. Full v1: Go frontend, interprocedural effects, explicit heap/call approximations, persistent incremental cache, JSON/SARIF/HTML, original source corpus, clean source demo and measured cold/warm runs. Optional after v1: read-only MCP facade, editor LSP, additional framework models. Optional features cannot displace locked v1 acceptance.

Supported source subset: Go packages in one module, trusted resolved dependencies, static calls, value flow through assignment/phi/conversion, structs/slices/maps under the allocation-site field abstraction, bounded known indirect calls, and recursion by summary fixed point. Path-insensitive; context-insensitive; field paths capped at depth two then wildcard. Reflection, unsafe, cgo, assembly, unbounded dynamic-call sets and unmodelled native effects are incomplete, not ignored. Goroutine/channel behavior is not a concurrency proof: emit unsupported diagnostics unless a conservative explicit model covers the operation.

Use three initial security categories: `untrusted` for input integrity, `secret` for disclosure, `path` for file-path handling. Rules apply category and operation-specific semantics; generic string escaping is not universal sanitization. Initial policy corpus covers request input to shell invocation, unsafe SQL string construction, outbound HTTP destinations and secret-to-log/export. Code pattern findings are not confirmed vulnerabilities.

## Limits and failure behavior

IR maximum: 16MiB JSON, 100,000 nodes, 400,000 edges, 128 source nodes, 32 labels per node, ASCII identifiers <=128 bytes, category names <=64 bytes, nesting depth <=64. Work budget counts node and edge processing; default 1,000,000 work units, hard configured maximum 10,000,000. Output witnesses: bounded by processed states; final release adds explicit total output cap 16MiB and marks truncation incomplete. Kernel graph-size limits plus work budget bound aggregate witness storage but are not a hard RSS quota.

Source input target: <=10,000 files, <=100MiB text, <=1MiB/file. Single owning analysis process; at most two bounded frontend workers. Cache budget 512MiB with oldest-unused eviction; tmp data <=512MiB; bounded evidence logs. Wall-time deadline 60 seconds by default, configurable <=300 seconds in v1. All limits and unsupported reasons are in report metadata.

Reliability target: deterministic restart/recompute after interrupted cache publication. No service uptime or distributed fault-tolerance claim. Immutable cache is disposable; source is never edited. No automatic retries of repository commands because none are authorized. Loader failures produce error/incomplete according to whether a valid snapshot was obtained.

Privacy: no telemetry or network by default; reports can reveal filenames, symbols and literal snippets. Default report excludes literal values and uses repository-relative paths. Public demo uses original synthetic source only. Cache and raw evidence are owner-only; retention default seven days or 512MiB, whichever is reached first; public evidence is separately reviewed. Deletion is not secure erasure.

Usability/accessibility: a text CLI always works without browser/account; static HTML semantic headings/table labels, keyboard links, no color-only severity, no CDN. Status wording separates coverage from findings. Portability: kernel builds wherever supported Go builds; full release initially Linux x86-64 (WSL2 on Linux filesystem acceptable). macOS/Windows source loading requires separate evidence before support claim.

## Non-goals

No whole-Go soundness claim, exploit generation, vulnerability-free certification, automatic code repair, production multi-tenant SaaS, distributed queue, Kubernetes, bespoke crypto, LLM judgement in the solver, unrestricted dependency downloads, customer-code upload, remote execution or giant frontend. No benchmark superiority claim over mature analyzers. Scale is synthetic test capacity, never user/production scale.
