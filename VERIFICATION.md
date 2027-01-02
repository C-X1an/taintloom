# Verification guide

[All docs](docs/README.md) · [Recorded results](VERIFICATION_REPORT.md) · [Claims and evidence](CLAIMS_EVIDENCE.md) · [Acceptance criteria](ACCEPTANCE_SPEC.md)

Start with the [one-time setup](README.md#quick-start). Run commands from the repository root. The [Makefile](Makefile) defines the checks and the [workflow](.github/workflows/verify.yml) shows how CI groups them.

## Choose a check

| Goal | Command |
| --- | --- |
| Check the compiler and 28 locked criteria | `make toolchain-check integrity` |
| Check formatting, vet and compilation | `make fmt-check lint typecheck` |
| Exercise the Go packages and CLI | `make unit integration` |
| Check the graph solver against the oracle | `make property` |
| Run the labelled Go corpus and acceptance tests | `make acceptance-full` |
| Check for data races with a C compiler and cgo | `make race` |
| Run the decoder fuzz smoke test | `make fuzz` |
| Exercise the regression tests against known faults | `make mutation` |
| Check tracked paths and scan the public tree | `make security-local` |
| Scan dependencies with pinned `govulncheck` and online database access | `make security-online` |
| Reproduce the examples | `make demo demo-source` |
| Build and test a fresh copy offline | `make clean-verify` |

A blocked or unrun check is a gap in evidence. `toolchain-check` and `security-online` use exit `3` for a missing prerequisite. Make can surface that as exit `2`. Keep failing logs and seeds for investigation.

## Run the grouped checks

- **`make verify-kernel`** groups the contract, style, compile, unit, race, integration and graph property checks.
- **`make verify-release`** adds the pinned compiler check, Go acceptance suite, fuzzing, mutation controls, both security checks, demos and clean reproduction. Run the [controlled benchmarks](BENCHMARKS.md#repeat-the-benchmarks) separately.
- **`make clean-verify`** creates a disposable public copy with empty build and module caches. It uses the prepared module archive as a local proxy, then runs [these checks](scripts/clean_verify.py). The race detector, online scan and mutation campaign run separately.

The [GitHub workflow](https://github.com/C-X1an/taintloom/actions/workflows/verify.yml) runs verification on pull requests, pushes to `main` and manual dispatch. The online scan is a separate job on pushes and manual dispatch. Check both job results when assessing a commit.

## Mutation controls

[The mutation runner](scripts/mutation.py) tests 13 specific faults in isolated copies. M01–M05 cover the graph kernel. M06–M13 cover invalidation, early cutoff, the fast loader, policy identity, path handling, report URIs and cache locking.

Each control requires a passing baseline, a failure at the expected assertion after mutation, and another pass after restoring the original bytes and verifying their SHA-256. Compilation failures do not count. The result applies only to these 13 faults.

## Capture evidence

```sh
python3 scripts/run_evidence.py --label unit --req AC-001 -- make unit
```

The [capture script](scripts/run_evidence.py) records the command, revision, working tree state, environment summary, exit code, duration and output hashes under `.work/evidence/`. Logs default to 1 MiB each. Timeout or overflow terminates the process group. Expected nonzero exits belong only to tests that explicitly assert those outcomes.

Keep sensitive arguments and logs out of public artifacts. A manifest records provenance without guaranteeing independent attestation. The [dated report](VERIFICATION_REPORT.md) discloses the limits of the automated reviews.
