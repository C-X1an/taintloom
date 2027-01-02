# Security policy

[All docs](docs/README.md) · [Threat model](THREAT_MODEL.md) · [Limitations](LIMITATIONS.md) · [Verification](VERIFICATION.md)

## Report a vulnerability

Use GitHub private vulnerability reporting if the repository offers it. Otherwise, contact the owner through a published private contact channel. Include the revision, platform, affected command and a small synthetic reproduction when possible.

Keep exploit details, credentials, private code and sensitive reports out of public issues, screenshots and logs. TaintLoom is experimental and offers no guaranteed response time.

## Interpret a report

A finding describes a possible path through the model. `COMPLETE` applies only to the supplied graph, or to the analyzed snapshot, supported Go subset and policy. `INCOMPLETE` signals a gap even when no findings appear. Neither outcome certifies that a program is safe.

## Handle source and reports

- Prepare dependencies separately with a trusted Go toolchain. Keep the [loader isolated](OPERATIONS.md#check-isolation) during source analysis.
- Treat source, caches and report text as untrusted. Never run the target program, its tests, generators, cgo tools or repository-supplied drivers during ingestion.
- Keep local reports and caches owner-only. Do not upload private code or expose reports through a server. Use original synthetic fixtures in public demonstrations.

Before release, review the [publication checklist](PUBLICATION.md), dependency scan, licenses, locked tests, ingestion canaries, report escaping and Git history. Resolve critical and high findings before release. Keep failing checks visible.
