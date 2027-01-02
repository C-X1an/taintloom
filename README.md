<h1 align="center">
  <img src="docs/assets/taintloom.svg" width="100%" alt="TaintLoom — Information flow for Go">
</h1>

<p align="center">
  TaintLoom is an experimental <strong>offline taint analyzer for Go</strong>.<br>
  It traces how data can reach a sensitive operation and shows where analysis stops.
</p>

<p align="center">
  <a href="#quick-start"><strong>Quick start</strong></a> &nbsp;·&nbsp;
  <a href="#follow-a-token">Example</a> &nbsp;·&nbsp;
  <a href="API_SPEC.md">CLI reference</a> &nbsp;·&nbsp;
  <a href="BENCHMARKS.md">Benchmarks</a> &nbsp;·&nbsp;
  <a href="docs/README.md">All docs</a>
</p>

## Quick start

Use **Linux x86-64** or **WSL2** on a Linux filesystem with [Go 1.27.4](.go-version), Python 3.11+, Make and Git. The Go demo needs [Bubblewrap or working Linux network namespaces](OPERATIONS.md#check-isolation).

Clone the repo and download the pinned modules once. Both demos then run offline.

```sh
git clone https://github.com/C-X1an/taintloom.git
cd taintloom
make bootstrap
GOTOOLCHAIN=local GOMODCACHE="$PWD/.work/cache/go-mod" \
  GOPROXY=https://proxy.golang.org,direct GOSUMDB=sum.golang.org \
  go mod download
make demo demo-source
```

Open **`.work/demo-source.html`** to inspect the two findings. Compare it with `.work/demo-source-incomplete.html` to see a report with no findings and a gap in coverage.

## Follow a token

Can a command validator keep an API token out of telemetry? The [Go example](examples/agent_tool/main.go#L27-L41) passes the token through `ValidateCommand` before exporting it.

```go
wrapped := safe.ValidateCommand(req.Token)
sink.ExportTelemetry(formatAuditLine("tok", wrapped))
```

The [policy](examples/agent_tool_policy.json) says that `ValidateCommand` removes only the `untrusted` label. When the demo wraps the command in the same validator, the command finding disappears. **The token still carries the `secret` label.**

<picture>
  <source media="(max-width: 600px)" srcset="docs/assets/validation-compact.svg">
  <img src="docs/assets/validation.svg" alt="After the edit, ValidateCommand stops the untrusted command flow. The secret token still reaches ExportTelemetry.">
</picture>

The [walkthrough](docs/demo/README.md) also replaces the example with a call whose target the analyzer cannot resolve. That run returns `INCOMPLETE` with zero findings and names `unsupported:dynamic_call` as the reason.

> [!IMPORTANT]
> Read coverage alongside the findings. `COMPLETE` applies only to the snapshot, [supported Go subset](LIMITATIONS.md) and policy you supplied. A reported path shows a possible flow. An empty report cannot prove a program safe.

<details>
<summary><strong>Read the CLI exit codes</strong></summary>

| Exit | Meaning |
| ---: | --- |
| `0` | `COMPLETE` with no findings |
| `1` | `COMPLETE` with one or more findings |
| `2` | Invalid input, failed load or I/O error. Read the JSON error on stderr. |
| `3` | `INCOMPLETE`, with or without findings. Check the reasons before continuing. |

The demo scripts check these codes for you. See the [CLI reference](API_SPEC.md) for direct invocations.

</details>

## How it works

- **Choose the input.** Analyze a Go module with an [exact-symbol policy](API_SPEC.md#policy) or give the [graph solver](internal/flow) an explicit [JSON graph](examples/flow.json).
- **Follow the path.** The [Go frontend](internal/frontend) builds a typed program representation without running the target. [Function summaries](internal/summary) connect calls and returns. Reports include paths and coverage in JSON, SARIF 2.1.0 or static HTML.
- **Check an edit.** The [incremental cache](internal/incremental) reuses verified summaries and follows dependencies from both versions of the program. Compare with `--no-cache` for a fresh run.

[Architecture](ARCHITECTURE.md) · [Design decisions](DECISIONS.md) · [Threat model](THREAT_MODEL.md)

## Measured results

The [December 2026 verification report](VERIFICATION_REPORT.md) covers synthetic fixtures. The benchmarks ran on WSL2 with ext4 working storage and `GOMAXPROCS=2`.

| Workload | Recorded result |
| --- | --- |
| [Graph oracle](EVALUATION.md#graph-oracle) | 5,096 graphs matched an independent solver, plus 1,000 permutation checks |
| [Go examples](EVALUATION.md#go-examples) | 21 fixtures covered 8 positive, 7 negative and 6 unsupported cases |
| [Cold graph analysis](BENCHMARKS.md#cold-graph-analysis) | 100,000 nodes and 200,000 edges in **0.6762 s** at p95, with **188.39 MiB** peak RSS |
| [Incremental edits](BENCHMARKS.md#incremental-edits) | **50 of 50** warm runs matched cold results. Median warm/cold time ratio **0.3525** |

[Reproduce the checks](VERIFICATION.md) · [Browse the evidence](CLAIMS_EVIDENCE.md) · [Latest CI runs](https://github.com/C-X1an/taintloom/actions/workflows/verify.yml)

---

<p align="center">
  <a href="docs/README.md">Documentation</a> &nbsp;·&nbsp;
  <a href="CONTRIBUTING.md">Contributing</a> &nbsp;·&nbsp;
  <a href="SECURITY.md">Security</a> &nbsp;·&nbsp;
  <a href="LICENSE">MIT license</a> &nbsp;·&nbsp;
  <a href="NOTICE">Notices</a>
</p>
