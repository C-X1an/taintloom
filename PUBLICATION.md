# Public release checklist

Publish the product root only: implementation, meaningful tests, original fixtures, dependency pins, build scripts, CI, product documentation and small vetted evidence. Exclude credentials, environment files, private personal material, raw agent transcripts, caches, downloaded toolchains and generated worktrees. Tests are essential reproducibility material, not disposable development clutter.

Run `make security-local` and inspect the staging index and Git history. Check licenses, claims, dependency notices, example provenance and all generated evidence. The allowlist/regex scanner is a preflight, not proof of no secrets. No source under analysis should be published without permission. The initial examples are original and synthetic.

A release needs current-toolchain clean reproduction and the applicable acceptance gate. Never describe a kernel milestone as the complete source analyzer. Pin action commits, keep CI credentials read-only and do not execute untrusted pull-request code with repository write secrets. Publish a real workflow badge only after the workflow exists. Verify a fresh public clone and links after publication.

Use experimental `0.x` releases (`v0.1.0`) to reflect experimental prototype scope and disclosed operational boundaries (no kernel-enforced OS quota `HA-004`, correlated autonomous review vs external audit, and WSL2/ext4 benchmark host disclosure). No production-support, vulnerability-free, or performance-superiority claim is made. Original source and documentation are MIT-licensed; dependencies and the unmodified OASIS SARIF v2.1.0 JSON Schema retain their own licenses and notices (see `NOTICE` and `DEPENDENCIES.md`).
