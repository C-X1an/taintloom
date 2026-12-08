# Security policy and boundaries

TaintLoom is experimental. The delivered kernel analyzes explicit IR graphs; full source ingestion remains under development. It is not a vulnerability-free certification tool. COMPLETE refers to the declared graph/model only. INCOMPLETE is never equivalent to no risk. A witness is a possible abstract path, not an exploit.

Use original public fixtures for demonstrations. Do not expose a server or upload private code. Keep local reports/cache owner-only. Do not run target code, tests, go:generate, cgo tools or repository-supplied drivers. The full loader must prove AC-016 before handling hostile source; environment flags alone do not provide OS isolation.

Report vulnerabilities through GitHub private vulnerability reporting when enabled. Until that is enabled, use the repository owner's published contact channel without posting exploit details or sensitive source in a public issue. No response-time SLA is promised. The repository has not yet been published by this handoff.

Before release: dependency vulnerability scan, licenses, locked input tests, source-ingestion canaries, escaping tests, release history audit and critical/high finding resolution. See THREAT_MODEL.md and VERIFICATION.md. Do not weaken tests to fix a red badge. No secret values in issues, logs, screenshots or examples.
