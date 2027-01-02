# Walkthrough

[All docs](../README.md) · [Quick start](../../README.md#quick-start) · [CLI reference](../../API_SPEC.md)

The demos use the compiled CLI and original synthetic fixtures. Complete the [one-time setup](../../README.md#quick-start) first. Run each command from the repository root.

## Trace one graph

```sh
make demo
```

Open `.work/demo.html` or read `.work/demo-result.json`. In [this graph](../../examples/flow.json), `tool.input` carries two labels. The wrapper removes `untrusted`. The CLI returns `1` and the remaining finding records this shortest path.

```json
{
  "source": "tool.input",
  "category": "secret",
  "sink": "outbound.log",
  "path": ["tool.input", "validated.wrapper", "outbound.log"]
}
```

## Compare three Go runs

```sh
make demo-source
```

[The demo script](../../scripts/demo_source.py) uses a disposable copy for both edits. It checks exit codes and coverage as well as findings.

| Module | Findings | Coverage |
| --- | --- | --- |
| [Original Go example](../../examples/agent_tool/main.go) | Command execution and token disclosure | `COMPLETE` · exit `1` |
| Command wrapped in `ValidateCommand` | Token disclosure only | `COMPLETE` · exit `1` |
| Replacement with an unresolved interface call | None | `INCOMPLETE` · exit `3` |

<picture>
  <source media="(max-width: 600px)" srcset="../assets/validation-compact.svg">
  <img src="../assets/validation.svg" alt="After the edit, ValidateCommand stops the untrusted command flow. The secret token still reaches ExportTelemetry.">
</picture>

The [policy](../../examples/agent_tool_policy.json) matches the fully qualified validator and lists the one category it cleans. The constant `req.SafeTag` stays separate from `req.Command`, even though both fields go to the same function.

Open `.work/demo-source.html` for the original run and `.work/demo-source-incomplete.html` for the replacement. Look for `unsupported:dynamic_call` in the second report. The original result is also available as `.work/demo-source.json` and `.work/demo-source.sarif`.

### Read a witness in the terminal

Use the first finding ID from the JSON report to print its source, transfers and destination.

```sh
report=.work/demo-source.json
id=$(python3 -c 'import json, sys; print(json.load(sys.stdin)["findings"][0]["id"])' < "$report")
.work/bin/taintloom explain --report "$report" --finding "$id"
```

## Inspect reuse and recovery

```sh
.work/bin/taintloom cache inspect --cache-dir .work/demo-cache
cat .work/demo-source-summary.json
```

The script compares the edited module with and without cached summaries. It checks that an unaffected summary was reused and that findings, coverage, reasons and diagnostics agree. In a temporary cache it also corrupts an object and checks that the result stays the same. A run with `--max-work 5` must report `INCOMPLETE` with `work_budget`.

For a separate test of the regression suite, run [the 13 mutation controls](../../VERIFICATION.md#mutation-controls) with `make mutation`.
