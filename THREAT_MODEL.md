# Threat model

Method: STRIDE-style threats plus explicit trust/assurance boundaries. Assets: source confidentiality, analysis integrity, host integrity, resource budget and truthful evidence. Actors: trusted local operator, untrusted repository author, untrusted cache writer, dependency maintainer, reviewing agent. No multi-tenant server; authentication is local OS ownership, not a new token system.

| ID | Threat | Precondition | Impact | Likelihood | Mitigation | Residual risk | Test |
| --- | --- | --- | --- | --- | --- | --- | --- |
| TH-001 | Malformed graph / huge input | Attacker controls input | memory/CPU denial | high | bytes/nodes/edges/depth/work caps; reject duplicates/unknowns | OS memory quota still needed | AC-006/007/027 |
| TH-002 | Repository executes loader hooks | Attacker controls module/env | code execution/exfiltration | high | clear driver/flags; approved Go binary; no generate/test; OS network/exec boundary | Go loader bugs; trusted dependency resolution needed | AC-016 |
| TH-003 | Path/symlink/replace escape | Attacker controls tree | read/write outside approved source | high | canonical snapshot; no symlink traversal; replace allowlist; owned output dirs | OS/filesystem race until immutable snapshot enforced | AC-016 |
| TH-004 | Sanitizer confusion | Attacker names a function Clean | false negative | high | exact symbol/signature/category model; no basename inference | trusted model can still be wrong | AC-002/017 |
| TH-005 | Unknown behavior treated safe | unsupported dynamic code | false assurance | high | explicit incomplete channel; preserve possible flow | incomplete classifier itself may miss constructs | AC-005/012/026 |
| TH-006 | Stale/deleted facts in cache | edits or tampered cache | missed findings/misleading trace | high | hash descriptors; union old/new invalidation; cold differential | digest trusted implementation; corrupted source snapshot | AC-013/014/015 |
| TH-007 | Hostile HTML/SARIF strings | source paths/symbols untrusted | script execution / report injection | medium | html/template escaping, no raw HTML, local assets, URI validation | browser bugs/unsafe downstream viewer | AC-018 |
| TH-008 | Source prompt injection | comments/instructions in repo | agent changes policy/exfiltrates | high for orchestrator | source is data; solver no model; agents obey canonical trusted root only | coding agent can misread hostile text | AC-016 + verifier |
| TH-009 | Supply-chain compromise | malicious tool/dependency/action | arbitrary code in development | medium | Go checksums, pinned actions/toolchain, minimal deps, license/vuln scan | upstream compromise not eliminated | AC-021/022 |
| TH-010 | Public leak | private resume/log/token staged | privacy/credential loss | medium | separate roots; allowlist exporter; history/content scans; synthetic demos | scanners have false negatives; manual review needed | AC-022 |
| TH-011 | Concurrent cache publication | two processes same cache | partial/index corruption | medium | single writer lock, atomic immutable objects, validate reads | network filesystems unsupported | AC-015 |
| TH-012 | Fake evidence / weak tests | implementer edits tests/results | unsupported portfolio claims | medium | locked criteria, independent oracle/mutations, raw hashes, read-only review | same owner can rewrite entire evidence; not attestation | AC-024/028 |

## Boundary decisions

The local OS, approved Go toolchain and operator-owned policy are trusted. Target source does not receive authority from being present on disk. Static analysis does not sandbox arbitrary native execution; the project must avoid target execution altogether, and the loader process still needs isolation. No root privileges or kernel weakening are authorized. No custom cryptography beyond standard SHA256 integrity identities.

Bearer tokens, mTLS, OAuth, delegated capabilities and tenant isolation are not part of this single-user CLI; adding them would not address the main threats. Network egress is unnecessary. Live secrets are neither inputs to examples nor logged. Dependency resolution happens in a separately authorized trusted preparation step; source analysis itself is offline.

Attack coverage is a list of tested cases, not a universal attack detection rate. Threat likelihood is qualitative. A passing threat test does not justify the adjective "secure." Independent audit is not claimed at seed stage. Host owner can replace code/policy/evidence; checksums only catch accidental changes and mismatches, not that adversary.
