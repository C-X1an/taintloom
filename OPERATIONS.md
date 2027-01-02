# Local setup and recovery

[All docs](docs/README.md) · [Quick start](README.md#quick-start) · [CLI reference](API_SPEC.md) · [Verification](VERIFICATION.md)

TaintLoom runs as a local CLI. You need no server, database, credentials or browser account. The static reports open directly from disk.

## Prepare a workspace

Use Linux x86-64 or a Linux directory in WSL2. In WSL2, clone under your Linux home directory so the build, temporary files and caches use the Linux filesystem. The [benchmarks](BENCHMARKS.md) document the storage setup.

| Tool | Use |
| --- | --- |
| [Go 1.27.4](.go-version) | Pinned build and verification toolchain |
| Python 3.11+, GNU Make and Git | Run the build, demos and verification scripts |
| Bubblewrap or `unshare` | Isolate the Go loader from the network |
| C compiler and cgo | Required for `make race` and `make verify-kernel` |

Run the [quick start](README.md#quick-start) once, from a trusted checkout. `make bootstrap` creates local directories and prints the Go version. The separate `go mod download` step needs network access. It populates `.work/cache/go-mod`, the same cache the Makefile uses for offline builds. The default global Go cache alone is insufficient.

```sh
make toolchain-check
make build
```

The [dependency list](DEPENDENCIES.md) links to checksums, action pins and notices. For another module, prepare its trusted dependencies separately and point the loader at the prepared module cache with `--go-mod-cache`.

## Check isolation

On the host, check that at least one of the following mechanisms works without elevated privileges.

```sh
bwrap --unshare-net --ro-bind / / --dev /dev --proc /proc -- true ||
  unshare -r -n true
```

The loader prefers a read-only Bubblewrap environment with a separate network namespace. It can fall back to `unshare -r -n` for network isolation. If neither works, source analysis normally returns `unsupported_environment`. Use the [graph demo](docs/demo/README.md#trace-one-graph) while investigating host support. Keep isolation enabled for untrusted input.

## Find local files

| Path | Contents |
| --- | --- |
| `.work/bin/taintloom` | Compiled CLI |
| `.work/cache/` | Go module, build and tool caches |
| `.work/tmp/` | Temporary files and disposable snapshots |
| `.work/demo-cache/` | Incremental summaries for the Go demo |
| `.work/demo*.html` | Local graph and source reports |
| `.work/evidence/` | Bounded command logs and manifests |

Keep reports, caches and evidence private. Paths, symbols and diagnostics may identify the source. Publish only reviewed examples made from synthetic data.

## Recover a run

1. Read the [exit code](API_SPEC.md#exit-codes), coverage reasons and diagnostics. A failed load cannot be repaired by reusing an old report.
2. Inspect the chosen cache with `taintloom cache inspect --cache-dir DIR`. TaintLoom checks identities and digests, quarantines damaged entries and recomputes when possible.
3. Repeat the same analysis with `--no-cache`. Compare findings, reasons, coverage and diagnostics. Performance counters may differ.
4. If necessary, clear only an owned, disposable cache with `taintloom cache clear --cache-dir DIR`. Keep source and policy files separate from cache directories.

For a reproducible rollback, check out a known revision and build with its matching toolchain, policy and schema. Rebuild disposable caches from source.

## Storage budget

The project budget includes the checkout, Git objects, worktrees, toolchains, dependencies, generated files and any caches outside the workspace. Route builds through the Makefile and count external roots explicitly with [the inventory script](scripts/disk_budget.py). Use at most two writable worktrees by default.

Aim for 10 GB or less. Stop growth at 12 GB to preserve a 3 GB margin below 15,000,000,000 bytes. Reserve space before downloads and builds, bound logs and monitor long runs. Remove only known project-owned generated files.

> [!NOTE]
> Inventory checks cannot enforce a hard quota. A strict guarantee requires an OS quota or dedicated volume covering all project writes. The [verification report](VERIFICATION_REPORT.md) records this as `HA-004`.
