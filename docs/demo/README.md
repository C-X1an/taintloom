# Demo strategy and offline walkthroughs

All three reviewer flows execute the real compiled `.work/bin/taintloom` binary completely offline on original synthetic fixtures. No credentials, network access, or external HTML assets are required.

## 30-second IR kernel flow

```sh
make bootstrap build demo
```

Executes `.work/bin/taintloom analyze-ir --input examples/flow.json`, verifies exit code `1` and remaining `secret` finding after `untrusted`-only sanitization, and writes escaped `.work/demo.html` and `.work/demo-result.json`.

## 2-minute real Go source flow

```sh
make demo-source
```

Runs `scripts/demo_source.py` on the real Go module in `examples/agent_tool/` with `examples/agent_tool_policy.json`:
1. Analyzes `examples/agent_tool/` offline in JSON, OASIS SARIF v2.1.0, and accessible static HTML (`.work/demo-source.{json,sarif,html}`) — verifies exit `1` (`COMPLETE`, 2 findings: `untrusted` command execution + `secret` telemetry leak despite `ValidateCommand` cleaning only `untrusted`, with zero false positive on `req.SafeTag`), and runs `taintloom explain`.
2. Wraps `req.Command` in modelled `safe.ValidateCommand` on a disposable copy — verifies `untrusted` stops while `secret` remains, warm == cold semantic equality, and clean summary reuse.
3. Replaces the main flow with an unimplemented interface call (`DynamicPlugin.Run`) — verifies exit `3` (`INCOMPLETE`, `unsupported:dynamic_call`) even with zero findings, writing `.work/demo-source-incomplete.html`.

## 5-minute engineering walkthrough

Included in `make demo-source` + `make mutation`:
- Cold (`--no-cache`) vs warm (`--cache-dir`) leaf edit equality and summary reuse inspection (`taintloom cache inspect`).
- Cache object byte corruption -> automatic quarantine and exact cold recomputation.
- Tight work budget (`--max-work 5`) -> exit `3` (`INCOMPLETE`, `work_budget`).
- Targeted 13-mutant negative control (`make mutation`) proving baseline PASS -> expected defect FAIL -> exact SHA-256 restore -> PASS (`M01`–`M05` kernel + `M06`–`M13` incremental/early-cutoff/fastload/policy/URI/cache-symlink security).
