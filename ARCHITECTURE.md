# Architecture

This document specifies the full v1 target. `internal/flow` and `analyze-ir` implement only the graph kernel at handoff. The source loader, summaries, cache and report adapters are separate planned modules; do not infer they exist from diagrams.

## Context and runtime

```mermaid
flowchart LR
  Dev[Developer or read-only agent] --> CLI[TaintLoom CLI]
  Src[Untrusted source snapshot] --> Loader[Bounded Go loader]
  Policy[Operator-owned models] --> CLI
  CLI --> Loader
  Loader --> SSA[Typed SSA and callgraph]
  SSA --> Sum[Function summaries and SCC worklist]
  Sum --> Solver[Finite labelled-flow solver]
  Solver --> Findings[Findings plus coverage diagnostics]
  Findings --> Reports[JSON SARIF static HTML]
  Cache[(Disposable local cache)] <--> Sum
  Reports --> Dev
```

A single owning CLI process coordinates a bounded loader subprocess and pure analysis modules. No network service or database is required. Input source and cache bytes are untrusted; policy is operator-authorized but still validated. Environment is snapshotted for analysis identity. The loader invokes the installed trusted Go tool, not repository-supplied executables; this remains a meaningful subprocess boundary (S18).

Module boundaries: `internal/flow` finite graph engine, `internal/frontend` snapshot/typecheck/SSA, `internal/summary` call/heap abstractions, `internal/incremental` dependency invalidation/cache, `internal/policy` symbol models, `internal/report` JSON/SARIF/HTML, `cmd/taintloom` CLI. Modules expose typed Go values and error/coverage results, not shell-command strings. Kernel imports standard library only. Frontend pins x/tools v0.53.0 once fetched/verified.

## Abstract semantics

The kernel input is an explicit directed possible-value-flow graph. Abstract facts are pairs `(source_node, category)` at a node. Transfer preserves a fact except a sanitizer listing exactly that category. Sink acceptance is category-specific (empty accepts means all). Sources introduce facts independently. Unsupported nodes preserve possible propagation and also make coverage incomplete. Join is set union; the graph is finite and work is explicitly bounded.

For deterministic witnesses, enumerate origins in lexicographic source/category order; run breadth-first search with sorted unique adjacency; record the first predecessor once. The result is a shortest abstract path with deterministic tie breaking. Stable finding key is `(source, category, sink)`. A witness is not evidence that branch conditions can be jointly satisfied.

Frontend semantic IR is not a naive interprocedural supergraph: connecting every return to every caller would manufacture cross-call paths. A summary relates symbolic input/receiver/heap origins to returns, modified heap fields and sink effects. Instantiate at each call site; apply source facts separately. Context-insensitive summaries are conservative but still preserve parameter-to-result relation. Recursion uses a callgraph SCC worklist until summaries stop growing. Queue only dependents whose summary changed. For direct calls the callee is exact; use RTA for bounded interface/indirect candidates where justified; unknown targets create incompleteness.

Heap abstraction: allocation-site objects, field paths of depth <=2, then wildcard. Weak updates (union) unless unique local ownership is proved; v1 does not perform strong updates. Maps and slices aggregate unknown indices. Unknown alias relation must widen, not drop an edge. This increases false positives; paired corpus tests quantify them. Concurrent channels, reflection and unsafe/cgo are excluded unless explicitly modelled; emit diagnostics. No hidden widening to a falsely empty set.

## Incremental identity and invalidation

Cache identity is SHA256 of canonical descriptor containing schema, analyzer version, Go toolchain, x/tools version, GOOS/GOARCH, build tags, module/dependency digests, model/policy bytes and normalized source snapshot. Function identity includes package path, receiver and signature; edits have separate body hashes. Persist old and new call/reference dependencies.

On an edit, compute changed/deleted/added functions; take reverse reachability over the union of OLD and NEW dependency edges, plus their SCCs. Recompute affected summaries from bottom rather than retaining monotone facts from the previous program (deletion is nonmonotone). Changes to policy/environment/dynamic-call target universe/global initializers conservatively invalidate the entire module. If dependency completeness is uncertain, fall back to cold analysis. Cold/warm equality compares semantic findings, witness identifiers and coverage; only performance/cache metadata is excluded.

Cache object publication: write bounded temp file in owned directory; flush file; rename to content digest; synchronize parent directory on supported Linux filesystem. Index is a reconstructible hint, not semantic authority. Checksums and descriptor equality are mandatory on every read. A concurrent writer lock prevents conflicting index publication; readers use immutable objects. Stale lock cannot justify reusing unchecked data. Cache deletion never deletes source.

```mermaid
sequenceDiagram
  participant U as CLI caller
  participant L as Snapshot and loader
  participant I as Invalidation
  participant S as Summary solver
  participant C as Cache
  U->>L: source root + trusted policy
  L->>L: bounds, environment, paths, typecheck
  L->>I: snapshot and old/new dependencies
  I->>C: validate cached descriptor/digest
  C-->>I: valid objects or cache miss
  I->>S: affected SCCs or cold fallback
  S->>S: finite fixed point with budgets
  S-->>U: findings AND coverage
  S->>C: atomic checked publication (optional)
```

## Trust boundary and dataflow

```mermaid
flowchart TB
 subgraph Untrusted
   U1[Repository text and dependency text]
   U2[Cached bytes]
 end
 subgraph Operator
   O1[Approved Go toolchain]
   O2[Policy/model file]
 end
 subgraph Restricted_analysis
   V[Bounded snapshot + validated loader environment]
   A[SSA / summaries / finite solver]
   R[Escaped result serialization]
 end
 U1 --> V
 O1 --> V
 O2 --> A
 U2 --> Check[Hash and schema check]
 Check --> A
 V --> A --> R
 R --> Out[Local report; reviewed synthetic export only]
```

No source-defined configuration, repository instructions or comments grant execution authority. Clear GOPACKAGESDRIVER, GOFLAGS and user-controlled tool overrides; set GOTOOLCHAIN=local, CGO_ENABLED=0, GOPROXY=off and owned caches. An offline pre-resolved dependency set is a prerequisite. Validate `replace` directives and all file paths against the approved snapshot. Environment variables alone are NOT a network sandbox; Linux release must deny network at OS boundary and verify canaries. A loader that cannot be constrained must refuse untrusted source analysis and offer trusted-fixture-only mode with accurate status.

## Scheduling, errors and lifecycle

One top-level run; max two frontend workers; no nested unbounded goroutine fanout. Deterministic sorted work queues. Context cancellation checked at entry and every kernel work unit. Deadline, memory/input/output/cache limits are in metadata. No retries for malformed input. Cache failure falls back to computation if resource budget permits; typecheck or source snapshot failure cannot be hidden behind old cache.

State ownership: snapshot and IR immutable for a run; summary maps owned by solver; cache lock owned by process; reports constructed from immutable final result. Startup validates config/schema/toolchain; shutdown cancels loader, waits/reaps it, deletes only owned temp files, and does not publish partial cache as valid.

```mermaid
stateDiagram-v2
  [*] --> Validating
  Validating --> Rejected: invalid contract
  Validating --> Loading: source mode
  Validating --> Solving: IR mode
  Loading --> Solving: supported snapshot
  Loading --> Incomplete: unsupported/load budget
  Solving --> Complete: fixed point and complete model
  Solving --> Incomplete: unknown/cancel/budget
  Complete --> Reporting
  Incomplete --> Reporting
  Reporting --> [*]
  Rejected --> [*]
```

Deployment is local CLI with optional static Pages report, not a multi-tenant service:
```mermaid
flowchart LR
 Workstation[Linux developer workstation] --> CLI[Local binary]
 CLI --> Disk[Owned source snapshot/cache/report]
 CI[GitHub standard runner] --> Public[Public source/tests/original fixtures]
 Public --> Checks[Build + verification]
 Checks --> Static[Reviewed synthetic HTML artifact]
 Static -.optional explicit publish.-> Pages[Static GitHub Pages]
```

## Component removal test

| Component | Requirement | Simpler alternative | Decision / property lost if removed |
|---|---|---|---|
| x/tools SSA | FR-004/005 | AST string matching | Typed operands/calls required; losing SSA makes semantics brittle |
| Own finite solver | FR-002 | Wrap third-party scanner | Core algorithm/evidence would disappear; retain |
| Summary/SCC module | FR-005 | Inline whole program | Recursion/shared callee handling and bounded reusable relations lost |
| Dependency cache | FR-007 | Always cold | Cold remains oracle/fallback; incrementality is explicit project claim |
| Coverage diagnostics | SEC-002 | Boolean finding result | False assurance from unsupported behavior; mandatory |
| Static report | FR-008/UX-001 | Raw JSON only | Human trace inspection worsens; keep small renderer, not SPA |
| SQL/Redis/Kafka/Kubernetes | None | Files and one process | No important property lost; excluded |
| Runtime LLM | None | Deterministic analysis | Would add cost/non-determinism without semantic guarantee; excluded |

API compatibility: version1 JSON input/output; reject unknown major versions. Additive output metadata allowed within minor revisions; locked acceptance behavior cannot change silently. Cache schema upgrade invalidates old caches; no database migrations. CLI error envelopes do not include secret literal content. Logs to stderr are diagnostic, JSON stdout is machine-only. Structured counters: nodes/edges/work/unknowns/cache hits/invalidation count; timing is separate from semantic hashes. No OpenTelemetry stack for a one-shot tool; introduce only if a real service later justifies it.
