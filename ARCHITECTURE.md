# Architecture

[All docs](docs/README.md) · [CLI reference](API_SPEC.md) · [Decisions](DECISIONS.md) · [Threat model](THREAT_MODEL.md)

TaintLoom runs two analyses behind one [local CLI](cmd/taintloom). The graph command follows labelled edges supplied by the caller. The source command builds a typed representation of a Go module and summarizes the effects of its functions. Each reports findings and coverage separately.

## Two paths to a report

```mermaid
flowchart TB
    Graph["JSON graph"] --> Solve["Labelled graph solver"]
    Solve --> IR["JSON with shortest paths"]
    Go["Go module"] --> Load["Offline loader and typed SSA"]
    Load --> Sum["Function summaries"]
    Policy["Symbol policy"] --> Sum
    Sum --> Reports["JSON, SARIF or HTML"]
```

| Start with | Command | Follow the implementation |
| --- | --- | --- |
| [Explicit graph](examples/flow.json) | `analyze-ir` | [Decoder](internal/flow/graph.go) → [Solver](internal/flow/solve.go) → [Output cap](internal/flow/cap.go) |
| [Go module](examples/agent_tool) | `analyze` | [Frontend](internal/frontend) → [Summaries](internal/summary) → [Reports](internal/report) |

## Graph semantics

Each fact pairs a source node with a category. Sources introduce facts, edges carry them and joins take their union. A sanitizer removes only the categories it lists. A sink selects categories to observe. An unknown node keeps possible flows alive and makes coverage incomplete.

The solver visits source and category pairs in lexical order. For each origin, breadth-first search follows sorted, unique neighbors and records the first predecessor. The resulting witness is a shortest path with deterministic tie breaking. The finding key is the source, category and sink.

Work and output limits bound the search and report size. The [independent oracle](EVALUATION.md#graph-oracle) checks reachability, witness structure and ordering on finite graphs.

## Go source analysis

### Load a snapshot

The [frontend](internal/frontend) snapshots the module, checks paths and module directives, and loads packages with an approved Go toolchain. The loader uses pre-resolved dependencies and a scrubbed environment. By default, Linux isolates its network access. See [isolation requirements](OPERATIONS.md#check-isolation) and the [threat model](THREAT_MODEL.md).

Typed static single assignment (SSA) form exposes value transfers. Rapid type analysis (RTA) bounds the set of candidate callees for supported indirect calls. Missing or excessive targets produce diagnostics. The [policy](internal/policy) matches fully qualified symbols and validates argument and result slots.

### Connect calls and returns

The [summary solver](internal/summary) records relationships between parameters, receivers, heap locations, sources, returns and sinks. Each call applies those relationships to its own arguments. This keeps a return from one call from flowing into an unrelated caller.

Recursive functions form strongly connected components in the call graph. A worklist revisits dependent summaries until they stop changing or the work budget runs out. The analysis is path-insensitive and uses context-insensitive summaries. A witness describes a possible abstract path. Branch conditions along it may be mutually exclusive.

### Approximate the heap

Allocation sites identify abstract objects. Field paths retain two levels of detail and then use a wildcard. Map keys and slice indices share abstract locations. Weak updates union facts, which can preserve extra possibilities. See the [semantic limits](LIMITATIONS.md#semantic-boundaries) for unsupported constructs and modeling assumptions.

## Incremental analysis

The [cache](internal/incremental) is optional. A clean `--no-cache` run provides the comparison for each edited snapshot.

1. **Check identity.** The [environment descriptor](internal/incremental/cache.go) covers schema and analyzer versions, Go and x/tools, platform, tags, module and dependency metadata, policy, dynamic targets, global initializers and work budget. Function identities and body hashes distinguish local changes.
2. **Find affected callers.** Compare functions across snapshots. The [invalidation logic](internal/incremental/invalidate.go) uses dependencies from both the old and new graphs, so a deleted call can invalidate its former callers.
3. **Recompute.** A body edit with unchanged effects can stop propagation early. For changed effects, rebuild affected summaries from the bottom of the lattice so deleted facts can disappear. Fall back to full analysis when reuse cannot be justified.
4. **Publish.** A writer lock serializes updates. The store stages immutable objects and manifests, checks digests and publishes through atomic renames with batched synchronization or a per-file fallback. The index can be rebuilt. Corrupt entries are quarantined or recomputed.

A cold and a warm report must agree on coverage, reasons, diagnostics and findings, including witnesses. Cache and timing metadata are outside that comparison. The [paired measurements](BENCHMARKS.md#incremental-edits) and [edit tests](internal/incremental/incremental_test.go) cover different changes.

## Reporting and lifecycle

The CLI owns validation, cancellation and report delivery. The graph stays immutable during a run. The solver owns its summary maps and the cache store owns its lock. A failed load cannot be replaced by stale cached results.

| Outcome | What a caller receives |
| --- | --- |
| Rejected input or failed I/O | JSON error on stderr and exit `2` |
| Unsupported behavior or exhausted analysis budget | Incomplete coverage with reasons and exit `3` when a report can be emitted |
| Completed analysis | Findings and coverage for the declared model, with exit `0` or `1` |

[Report adapters](internal/report) produce bounded JSON, SARIF 2.1.0 or escaped, self-contained HTML for source analysis. No target executable, hosted service, database or runtime language model is required. See [CLI contracts](API_SPEC.md) for versioned fields and [decision records](DECISIONS.md) for the tradeoffs.
