# Deployment and operations

## Local baseline

One CLI, no local services. From the public directory: `make bootstrap`, `make verify-kernel`, `make demo`. Bootstrap reports toolchain and creates owned build/cache paths; it does not download tools or grant permission. The compatibility kernel can run on Go1.23.2, but official target verification requires Go1.27.4. `make toolchain-check` is a separate strict gate.

Exact current Linuxamd64 Go artifact: `https://go.dev/dl/go1.27.4.linux-amd64.tar.gz`, SHA256 `7226736c2339719cda28fbf3a54d71aa63bcefe376e98cef00034268dab24840` (S21). Codex may download only into the owned toolchain directory after disk reservation; verify checksum before extraction. Other architectures must fetch their own official matching checksum; never reuse this one.

`make build`, `make fmt-check`, `make lint` (go vet), `make typecheck` (Go compile/test without running tests), `make unit`, `make integration`, `make acceptance-kernel`, `make property`, `make fuzz`, `make mutation`, `make benchmark`, `make demo`, `make clean-verify`. Full source gates are `make acceptance-full`, `make security-online`, `make demo-source`; seed commands deliberately report NOT RUN/nonzero until implementation/evidence is available. `make verify-release` must never be aliased to the smaller kernel suite.

Local file layout: `.work/bin`, `.work/cache`, `.work/tmp`, `.work/evidence`, `.work/demo.html`. Source is immutable input. No port needs to be opened; HTML opens as a local file. No .env file or API key needed. Future settings are command flags/validated JSON, not arbitrary shell variables.

## CI and release

GitHub Actions uses standard Ubuntu runner, read-only contents permission, exact checkout/setup-go SHAs and Go1.27.4. PR jobs run format/vet/typecheck/build/kernel tests/race/property/fuzz and contract hash checks. No pull_request_target execution of untrusted code, no secret-dependent PR checks, no self-hosted runner. Manual release job additionally runs full acceptance and fails while missing. Benchmark smoke is small; full performance corpus manual/controlled host only. Dependency scans needing network are separate truthful gates.

Release binary requires pinned supported compiler, platform matrix evidence, license/inventory, public export audit and exact checksum. Do not publish a release as complete while full acceptance is NOT RUN. An experimental source seed may be public with that status explicit, but user requested final completion remains work.

## Observability and recovery

One-shot command exit status plus versioned JSON coverage is health. No liveness/readiness HTTP endpoints. Log counts and timing to stderr, not source literal values. Cache is disposable: checksum error -> quarantine owned cache object (bounded) -> cold recompute; unsupported schema -> miss; no silent old-result fallback. Atomic report write temp+rename, cleanup on cancel. Backup source through Git; do not back up cache by default. Report exports are public-safe synthetic artifacts only.

Rollback uses previous tagged binary with its matching schema/model; incompatible cache invalidated. Disaster recovery is clean checkout, verified toolchain, bootstrap and recomputation. Scaling to10x first profiles summaries and graph memory;100x may need partitioning/streaming facts, not an automatic Kubernetes migration. No production service/availability claim.

## Disk envelope

Count ALL project-created bytes: checkout, git objects, worktrees, toolchains, dependency/build caches, temp files, screenshots, logs and downloads, even outside the primary root. Route them into one controlled parent with GOCACHE/GOMODCACHE/GOPATH/TMPDIR/XDG_CACHE_HOME and optional browser paths. Default at most two writable worktrees with shared bounded caches. No Docker images/local models or full browser download without an explicit budgeted need.

Normal target <=10GB; stop new disk-growing tasks at12GB; preserve3GB margin below15,000,000,000-byte ceiling. Preflight projected writes, stream logs with bounds, measure before/after each build/download and periodically during long commands. Refuse unbounded writes and record narrow blocker. Clean only known project-owned generated files; preserve source and essential evidence; never global prune/delete unrelated user files.

A polling script is NOT a hard filesystem quota. For a strict guarantee, provision an OS-enforced <=15GB project quota/volume and route every incremental write there. Without that boundary the tool can observe and conservatively stop growth, but must not claim impossibility of transient overshoot. Keep heavy verification on remote CI when local quota cannot be established. HA-004 records privileged quota setup if needed; no kernel or admin bypass.
