# CLI and data formats

[All docs](docs/README.md) · [Setup](README.md#quick-start) · [Walkthrough](docs/demo/README.md) · [Limits](LIMITATIONS.md)

Build with `make build` after preparing the [module cache](OPERATIONS.md#prepare-a-workspace). The CLI is in `.work/bin/taintloom`. Examples below run from the repository root.

[Analyze Go](#analyze-go) · [Policy](#policy) · [Reports](#reports) · [Graph input](#graph-input) · [Cache](#cache) · [Exit codes](#exit-codes)

## Analyze Go

```sh
.work/bin/taintloom analyze \
  --root examples/agent_tool \
  --policy examples/agent_tool_policy.json \
  --cache-dir .work/demo-cache \
  --format json --output .work/report.json
```

The example returns **exit `1`** because it finds two possible flows. For an automated check of the expected status, use `make demo-source`.

| Option | Behavior |
| --- | --- |
| `--root DIR` | Required directory containing the Go module |
| `--policy FILE` | Required operator-approved JSON policy |
| `--format FORMAT` | `json` by default, or `sarif` or `html` |
| `--output FILE` | Write outside the source root. The default is stdout. |
| `--cache-dir DIR` | Enable incremental analysis with a separate, owned cache |
| `--no-cache` | Force a cold analysis, even with a cache directory |
| `--tags LIST` | Comma-separated build tags |
| `--go-cache DIR` | Go build cache |
| `--go-mod-cache DIR` | Pre-resolved Go module cache |
| `--deadline DURATION` | Positive duration up to `300s`, default `60s` |
| `--max-work N` | Work budget, default 1,000,000 and maximum 10,000,000 |
| `--max-output-bytes N` | Serialized output cap, default and maximum 16 MiB |

The loader requires [OS network isolation](OPERATIONS.md#check-isolation) by default. The explicit `--allow-unisolated-loader` option permits an environment-only fallback if isolation is unavailable. In that case the report records `env_scrub_only_unisolated`. Keep this fallback disabled for untrusted inputs.

## Policy

A version 1 policy contains an array of models. Each model matches an exact package-qualified symbol such as `example.org/pkg.Func` or `(*example.org/pkg.Type).Method`. A matching basename alone has no effect.

This is the sanitizer entry from the [complete demo policy](examples/agent_tool_policy.json).

```json
{
  "symbol": "example.org/agenttool/safe.ValidateCommand",
  "kind": "sanitizer",
  "args": [0],
  "results": [0],
  "categories": ["untrusted"],
  "precondition": "trusted_model"
}
```

| Kind | Model |
| --- | --- |
| `source` | Introduces categories at result or output argument slots |
| `sink` | Observes incoming values at argument slots |
| `sanitizer` | Removes specified categories between argument and result slots |
| `propagator` | Transfers values from argument to result slots |

Slots are zero-based. Argument `-1` refers to a method receiver. The [policy parser](internal/policy/policy.go) validates slots and signatures. A signature mismatch marks analysis `INCOMPLETE` and prevents sanitization. Use an operator-reviewed wrapper for a conditional sanitizer. The analyzer cannot prove its branch preconditions.

## Reports

The [JSON report](internal/report/report.go) carries schema and analyzer versions, module path, snapshot and policy digests, environment identity, toolchain metadata, limits and statistics.

- Read `coverage`, `reasons` and `diagnostics` together, including when `findings` is empty.
- Each [finding](internal/summary/types.go) has an ID, rule, category, source, sink and ordered `witness`. Steps carry a function, module-relative file, line, column, byte offset, transfer kind and detail.
- Compare coverage, reasons, diagnostics and findings when checking cold and cached results. Cache statistics may differ.

### Explain a finding

```sh
.work/bin/taintloom explain --report .work/report.json --finding ID
```

Replace `ID` with a value from `findings[].id` in the source JSON. The [walkthrough](docs/demo/README.md#read-a-witness-in-the-terminal) shows how to extract it automatically.

### SARIF and HTML

The [SARIF renderer](internal/report/sarif.go) emits version 2.1.0. Results include a rule ID, message and locations. Witnesses map to `codeFlows[].threadFlows[].locations`. The run properties and invocation notifications expose coverage. `executionSuccessful` describes execution of the tool. Check coverage separately.

Artifact paths use relative URIs. The [offline validator](scripts/validate_sarif.py) uses the [pinned OASIS schema](spec/sarif-schema-2.1.0.json). See [NOTICE](NOTICE) for attribution.

HTML reports use escaped content, a restrictive content security policy and no external assets. The source report formats share the output cap. Truncation marks coverage incomplete. An impossibly small envelope budget is an argument error.

## Graph input

```sh
.work/bin/taintloom analyze-ir --input examples/flow.json
```

This command accepts one regular UTF-8 JSON file and writes a deterministic JSON result to stdout. It supports `--max-work` and `--max-output-bytes`. The [demo graph](examples/flow.json) has two labels. A minimal single-label input looks like this.

```json
{
  "version": 1,
  "nodes": [
    {"id": "request", "kind": "source", "labels": ["untrusted"]},
    {"id": "call", "kind": "sink", "accepts": ["untrusted"]}
  ],
  "edges": [{"from": "request", "to": "call"}]
}
```

For that minimal graph, the CLI exits `1` and returns the following result.

```json
{
  "version": 1,
  "coverage": "COMPLETE",
  "reasons": [],
  "findings": [
    {
      "source": "request",
      "category": "untrusted",
      "sink": "call",
      "path": ["request", "call"]
    }
  ],
  "work": 3
}
```

<details>
<summary><strong>Graph schema and limits</strong></summary>

Each node needs a unique `id` matching `[A-Za-z0-9_.:/-]{1,128}` and a valid `kind`. Categories match `[A-Za-z0-9_.-]{1,64}`. Category lists use distinct entries.

| Kind | Effect |
| --- | --- |
| `source` | Introduce nonempty `labels` |
| `flow` | Propagate incoming facts |
| `sanitize` | Remove exactly the categories in the nonempty `cleans` array |
| `sink` | Observe categories in `accepts`, or all categories if omitted or empty |
| `unknown` | Preserve possible propagation and mark coverage incomplete |
| `constant` | Introduce no fact. Explicit incoming edges still carry facts. |

The [decoder](internal/flow/graph.go) rejects duplicate keys, unknown fields, duplicate IDs, missing endpoints and nonempty fields that do not apply. Repeated edges are normalized. The limits are 16 MiB, depth 64, 100,000 nodes, 400,000 edges, 128 source nodes and 32 categories per node.

`work` counts processed node and edge units. Findings are ordered by source, category and sink, with one canonical shortest path each. Reasons include `unknown:<node>`, `work_budget` and `cancelled`. An empty list serializes as an array.

</details>

## Cache

```sh
.work/bin/taintloom cache inspect --cache-dir .work/demo-cache
```

Inspection reports counts of indexed functions, valid and corrupt objects, quarantined entries and bytes. Use `taintloom cache clear --cache-dir DIR` only to discard a cache you own.

The [store](internal/incremental/cache.go) keeps a writer lock, content-addressed objects, manifests and a rebuildable index under `v1/`. Each summary object records schema, environment, function and body identities, outgoing dependencies, the summary and a payload digest. See [invalidation and recovery](ARCHITECTURE.md#incremental-analysis) for reuse rules.

## Exit codes

| Analysis exit | Interpretation |
| ---: | --- |
| `0` | `COMPLETE` with zero findings |
| `1` | `COMPLETE` with findings |
| `2` | Invalid request or an error reading, loading or writing data |
| `3` | `INCOMPLETE` regardless of finding count |

For exit `2`, read the JSON error on stderr. The [CLI](cmd/taintloom/main.go) uses codes including `invalid_argument`, `invalid_graph`, `policy_invalid`, `read_failed`, `load_failed`, `unsupported_environment` and `write_failed`.

```json
{"error":{"code":"invalid_argument","message":"--root and --policy are required"}}
```

Treat each exit explicitly in a script. A blanket `|| true` hides errors as well as expected findings. The CLI and versioned files form the public interface. Contract changes need a [decision record](DECISIONS.md) and regression fixtures.
