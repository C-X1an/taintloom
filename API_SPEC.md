# API and data specification

## Implemented kernel CLI

`taintloom analyze-ir --input FILE --max-work 1000000`

Reads one UTF-8 JSON graph, writes one deterministic JSON result to stdout. Exit 0: complete with no findings. Exit 1: complete with findings. Exit 2: invalid input/options or I/O error (JSON error object to stderr). Exit 3: incomplete, even when findings are present. Do not use shell `|| true` to hide unexpected exits; demos assert expected exit codes.

Input v1:
```json
{"version":1,"nodes":[{"id":"request","kind":"source","labels":["untrusted"]},{"id":"call","kind":"sink","accepts":["untrusted"]}],"edges":[{"from":"request","to":"call"}]}
```

Node fields: `id` required ASCII identifier (1-128 bytes); `kind` one of source/flow/sanitize/sink/unknown/constant; `labels` only for source, nonempty distinct categories; `cleans` only for sanitize, nonempty distinct categories; `accepts` only for sink, optional distinct categories (empty accepts all). Categories match `[A-Za-z0-9_.-]{1,64}`. Non-applicable nonempty fields rejected. Duplicate nodes rejected, endpoints must exist, duplicate edges normalized. `constant` is a node that introduces no fact; an incoming edge explicitly represents possible taint and is still honored, so frontend must not add false edges to literals. `unknown` is an unsupported transfer marker, not a fabricated finding.

JSON duplicate keys are invalid at any level. Unknown fields invalid. Maximum nesting depth64 and bytes16MiB. Exact source maximum128; totalnodes100k/edges400k; per-node categories<=32. Graph edges/nodes order has no semantic significance.

Output v1:
```json
{"version":1,"coverage":"COMPLETE","reasons":[],"findings":[{"source":"request","category":"untrusted","sink":"call","path":["request","call"]}],"work":3}
```

`work` counts processed node/edge units and is deterministic for canonical input. Coverage either COMPLETE or INCOMPLETE. Reasons sorted unique strings: `unknown:<node>`, `work_budget`, `cancelled`; full release adds explicit frontend/cache/output reasons. Findings are sorted by source/category/sink, one canonical shortest path each. Empty arrays are arrays, not null. A complete graph result describes only the supplied graph/model, not arbitrary source.

## Full v1 source mode (specified, not implemented in the seed)

`taintloom analyze --root DIR --policy FILE --format json|sarif|html --cache-dir DIR --deadline 60s --max-work 1000000 --output FILE`

`taintloom explain --report FILE --finding ID`; `taintloom cache inspect --cache-dir DIR`; `taintloom cache clear --cache-dir DIR` (owned cache only, never source). Default output is stdout JSON; HTML/SARIF file writes reject source-root destinations and existing symlinks. `--no-cache` is the cold oracle. Root must be a real canonical directory; default network disabled; source and dependencies use approved snapshot paths.

Source result envelope contains schema/analyzer versions, snapshot and policy SHA256, toolchain/build fingerprint, coverage status/reason codes/affected locations, findings, stats and limits. Finding ID hashes rule/category/source/sink/stable source positions; witnesses carry module-relative path, byte offsets and line/column spans, transfer kind, call-site/summary identifiers. No literal values by default. Metadata time/cache fields excluded from semantic equivalence, all semantic diagnostics included. Return codes keep kernel convention.

Policy schema v1:
```json
{"version":1,"models":[{"symbol":"example.org/demo/input.Read","kind":"source","results":[0],"categories":["untrusted"]},{"symbol":"example.org/demo/exec.Run","kind":"sink","args":[0],"categories":["untrusted"]},{"symbol":"example.org/demo/path.Clean","kind":"sanitizer","args":[0],"results":[0],"categories":["path"],"precondition":"trusted_model"}]}
```

Symbol is exact import path + receiver-qualified function name; no basename wildcard default. Receiver is slot -1 only when documented; positional args/results nonnegative. Models validate against loaded signatures; mismatch makes incomplete and does not sanitize. A conditional sanitizer needs a proven branch condition; v1 instead models validated wrapper functions whose contract is operator-reviewed. Model changes invalidate all cached summaries.

## On-disk contracts

`.work/cache/v1/objects/<sha256>.json`: descriptor, summary relation, dependency edges and payload hash. `index.json` maps functionidentity to object hashes; a hint only. `.work/cache/LOCK` single-owner lock, no stale-lock autodeletion without process/ownership checks. `.work/tmp/<run-id>/` bounded ephemeral files. Unknown cache versions ignored/recomputed; malformed cache cannot inject a policy or shell command.

Stable summary schema fields: version, function_id, body_hash, environment_hash, policy_hash, parameter_count, result_count, origins, relations (inputslot/heap/source -> outputslot/heap/sink), calls (callee/callsite), unknowns. Relations stored sorted unique; no executable serialization.

No REST server/RPC/event bus/database in v1. CLI process boundary is the protocol; read-only agent integration consumes JSON. An optional later MCP adapter may call the CLI with fixed argv and an approved root, never arbitrary shell text. It cannot change policy or mutate source.

Error envelope: `{ "error": { "code": "invalid_graph", "message": "bounded nonsecret diagnostic" } }`. Messages never echo whole inputs/secrets. `invalid_argument`, `invalid_graph`, `read_failed` are kernel codes. Full release adds `load_failed`, `unsupported_environment`, `policy_invalid`. No automatic retries except cache miss -> cold recomputation. Compatibility changes need ADR and fixtures.

## SARIF v2.1.0 mapping (full implementation target)

Use OASIS SARIF2.1.0 (S47), `version: "2.1.0"`, `runs[].tool.driver` with name/version/rules, findings in `results` with ruleId/message/locations, normalized relative artifact URI and region line/column. Witnesses map to `codeFlows[].threadFlows[].locations`. Analysis incomplete must be visible in `invocations[].toolExecutionNotifications` with affected rule/location and `executionSuccessful` reflecting tool execution rather than a vulnerability-free claim. Also retain explicit coverage in run properties; never omit it from HTML/JSON for SARIF convenience. Empty findings on incomplete analysis must not generate a "safe" summary. Validate against pinned OASIS JSON schema and test the downstream viewer on an original fixture. Reject unsafe/absolute/remote artifact URIs in public export. No schema binary is bundled until fetched and hashed.

Kernel CLI currently targets Linux (including WSL2 Linux filesystem), using no-follow/nonblocking regular-file opens. The pure flow library is portable; other CLI OS builds need separate source and test evidence.
