# Limitations

TaintLoom v0.1.0 is an experimental information-flow analyzer covering explicit JSON IR graphs (`analyze-ir`) and a declared bounded Go source subset (`analyze`).

## Semantic boundaries

- **Path- and context-insensitive:** Both the IR kernel and Go summary solver are path-insensitive possible-flow analyzers. Witnesses are abstract paths, not feasible execution traces or confirmed exploits. Summary instantiation avoids cross-return confusion across callers, while individual function summaries remain context-insensitive over callers.
- **Heap & call abstraction:** Struct fields are tracked to depth 2 then collapsed to wildcard (`*`); maps and slices aggregate indices under wildcard (`[]`); updates are weak (union). Dynamic/interface calls use module-rooted RTA capped at 16 targets; empty or exceeding target sets emit `unsupported:dynamic_call` and conservatively propagate arguments to returns.
- **Unsupported Go constructs:** `reflect`, `unsafe`, `cgo`, assembly/bodyless extern functions, channels, goroutines, and unmodelled external calls are outside v1 semantics and mark coverage `INCOMPLETE` (exit 3). `COMPLETE` covers only the declared snapshot, v1 subset, and operator policy model — never proof that a program is safe.
- **Package `init()` globals:** Global variable changes invalidate the entire module cache via `GlobalsInitHash`. Implicit `init()` -> `main()` value flow without an explicit call edge is not modeled in v1.
- **Model trust:** Policy models are operator-supplied. An inaccurate sanitizer model can hide a real flow; signature mismatches conservatively disable sanitization and emit `INCOMPLETE`.

## Platform, security, and operational boundaries

- **Linux x86-64 / WSL2 target:** The CLI uses Linux `O_NOFOLLOW`/`O_NONBLOCK` file opens, `flock`, and Linux `unshare -r -n` network namespace isolation. Hosts where unprivileged user namespaces are disabled fail closed with `unsupported_environment` unless `--allow-unisolated-loader` is explicitly passed (which records `isolation: "env_scrub_only_unisolated"` in report metadata). Windows/macOS native source loading is not claimed.
- **Incremental performance at small scale (B03):** While warm runs reuse ~90% of unchanged summaries with 50/50 exact warm == cold semantic equality on the 200-leaf corpus, end-to-end warm/cold median ratio was 0.998 (target `<=0.50` not met at 200-function scale) because whole-module `packages.Load` and per-object `fsync` overhead on WSL2 virtual disk exceed the summary-solving time saved on small modules.
- **Verification boundaries:** The IR oracle covers 5,096 finite graphs; mutation testing covers 9 enumerated critical faults; the Go eval corpus covers 20 synthetic fixtures; fuzzing is bounded to 10s smoke runs. Local `go test -race` requires `gcc` (absent on local WSL2; executed on GitHub Actions `ubuntu-latest`). Disk monitoring (`scripts/disk_budget.py`) is an inventory check, not a kernel-enforced filesystem quota (`HA-004`). Adversarial review was performed sequentially in the same agent session and is not an independent external audit.
