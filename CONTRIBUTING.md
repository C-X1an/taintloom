# Contributing to TaintLoom

[All docs](docs/README.md) · [Architecture](ARCHITECTURE.md) · [CLI contracts](API_SPEC.md) · [Security policy](SECURITY.md)

A useful contribution starts with a small, reproducible case. A synthetic Go module or JSON graph lets reviewers see exactly which flow or coverage reason should change.

## Before you edit

1. Read the [contributor contract](AGENTS.md), [requirements](PRD.md) and [locked acceptance criteria](ACCEPTANCE_SPEC.md).
2. Follow the [quick start](README.md#quick-start) and check the [Linux prerequisites](OPERATIONS.md).
3. Choose a focused change. Add a regression case that distinguishes the old behavior from the expected result.

## Check the change

```sh
make verify-kernel
make acceptance-full
make security-local
```

Run the relevant [mutation and security checks](VERIFICATION.md) as well. For source analysis, include the applicable Go fixtures. For cache changes, compare the same edit with and without reuse.

Use Go formatting, explicit errors, bounded input and output, deterministic ordering and visible coverage gaps. Keep locked tests and hashes intact. If you find a contract defect, preserve a reproducible example and follow the exception process in the [specification](ACCEPTANCE_SPEC.md).

## Submit for review

- Describe the observed behavior, the change and the limits of your evidence.
- List the commands you ran, including any failures or checks you could not run.
- Explain the license, security implications, size and exact pin of any new dependency.
- Include only product files and original or authorized fixtures. Keep credentials, personal files, customer code, raw sessions, caches and downloaded tools out of Git.

Original contributions use the [MIT license](LICENSE). Preserve [third-party notices](NOTICE). Report security issues through the [private reporting process](SECURITY.md#report-a-vulnerability).
