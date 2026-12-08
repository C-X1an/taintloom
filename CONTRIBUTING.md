# Contributing

TaintLoom is experimental and the initial implementation is an IR kernel. Read AGENTS.md, architecture, API and locked acceptance before changes. Submit small focused changes with regression tests and evidence for the claimed scope. Use Go formatting, explicit errors and bounded input/output. Preserve deterministic results and explicit coverage.

Run `make verify-kernel` plus affected mutation/security checks. Full-source contributions must also implement the relevant locked acceptance fixtures. Do not weaken tests or rewrite expected hashes to make CI pass. Discuss an actual contract defect with reproducible evidence and preserved exception record. New dependencies need license/security/size rationale and exact pins.

Only product files belong in this repository. No credentials, personal research, customer code, raw agent transcripts, build caches or downloaded binaries. Security reports follow SECURITY.md. Original contributions are MIT-licensed; retain third-party notices. No production support or response-time promise.
