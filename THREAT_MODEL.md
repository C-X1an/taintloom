# Threat model

[All docs](docs/README.md) · [Security policy](SECURITY.md) · [Architecture](ARCHITECTURE.md) · [Verification](VERIFICATION.md)

TaintLoom is a single-user local CLI. The assets at risk are source confidentiality, analysis integrity, host integrity, resource budgets and the reliability of published evidence.

## Trust boundaries

| Boundary | Assumption |
| --- | --- |
| Operator | The local OS, approved Go toolchain and operator-selected policy are trusted. Policy files still require validation. |
| Source | Files, comments and build directives are untrusted data. The analyzer must avoid executing the target. |
| Cache | Treat persisted bytes as untrusted. Check identities and digests before use. A host owner can replace the analyzer and its evidence. |
| Network | Prepare dependencies in a separate trusted step. The source loader uses [Linux isolation](OPERATIONS.md#check-isolation) by default. |
| Reports | Paths, symbols, diagnostics and evidence may be sensitive. Review synthetic material before publishing it. |

No elevated privileges or changes to kernel restrictions are required by the design. Local OS ownership controls access. There is no multitenant API, bearer token system or remote execution service.

## Threat register

The register uses qualitative likelihood estimates and STRIDE-style analysis. Check identifiers refer to the [locked criteria](ACCEPTANCE_SPEC.md). Each entry describes a risk that remains after controls.

### Inputs and model behavior

| ID · likelihood | Threat and impact | Control and remaining risk | Checks |
| --- | --- | --- | --- |
| TH-001 · High | Oversized or malformed graphs consume memory or CPU. | Bound input size, depth, graph size and work. Reject duplicate keys and unknown fields. Hard memory limits still require OS support. | AC-006, 007, 027 |
| TH-002 · High | A module or environment attempts to execute a loader hook. | Clear drivers and flags, use approved tools and isolate the loader. Toolchain defects and dependency preparation remain in scope. | AC-016 |
| TH-003 · High | A path, symlink or module replacement escapes the approved tree. | Validate paths, snapshot source and use owned output directories. Filesystem races remain a boundary concern. | AC-016 |
| TH-004 · High | A similarly named function is mistaken for a sanitizer and hides a flow. | Require exact symbols, signatures and categories. A trusted model can still be wrong. | AC-002, 017 |
| TH-005 · High | Unknown behavior produces false assurance. | Preserve possible propagation and report incomplete coverage. The classifier can still miss an unsupported construct. | AC-005, 012, 026 |

### Cached state and reports

| ID · likelihood | Threat and impact | Control and remaining risk | Checks |
| --- | --- | --- | --- |
| TH-006 · High | A changed program or damaged cache leaves stale facts. | Check descriptors, invalidate old and new dependencies and compare cold runs. Correctness still relies on the snapshot and implementation. | AC-013, 014, 015 |
| TH-007 · Medium | Untrusted paths or symbols inject content into reports. | Escape HTML, use local assets and validate URIs. Browsers and downstream viewers have their own trust boundaries. | AC-018 |
| TH-008 · High for reviewing agents | Instructions in source comments attempt to change policy or expose data. | Treat source as data and keep policy under operator control. An external reviewing agent can still misinterpret hostile text. | AC-016 and review |
| TH-011 · Medium | Two writers publish partial or conflicting cache entries. | Lock the writer, publish immutable objects atomically and validate reads. Network filesystems are outside the supported scope. | AC-015 |

### Dependencies and publication

| ID · likelihood | Threat and impact | Control and remaining risk | Checks |
| --- | --- | --- | --- |
| TH-009 · Medium | A compromised tool, action or dependency runs code during development. | Pin dependencies and actions, verify checksums and run scans. Upstream compromise remains possible. | AC-021, 022 |
| TH-010 · Medium | Staging private files, logs or credentials exposes them publicly. | Separate workspaces, check the allowlist and review content and history. Scanners can miss sensitive data. | AC-022 |
| TH-012 · Medium | Weak tests or altered results support an incorrect claim. | Lock criteria, use an independent oracle and mutation tests, preserve hashes and review evidence. A single owner can still replace the full record. | AC-024, 028 |

The [verification report](VERIFICATION_REPORT.md) records the cases exercised and the limits of the automated reviews. Those checks cannot establish a universal detection rate or independent external assurance.
