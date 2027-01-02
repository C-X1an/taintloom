# Release checklist

[All docs](docs/README.md) · [Verification](VERIFICATION.md) · [Dependencies](DEPENDENCIES.md) · [Security policy](SECURITY.md)

## Review the public tree

- [ ] Include implementation, meaningful tests, original fixtures, dependency pins, build scripts, CI, documentation and reviewed evidence.
- [ ] Exclude credentials, environment files, personal material, raw sessions, downloaded tools, generated worktrees and caches. Confirm permission for any source used in examples.
- [ ] Run `make security-local`. Inspect the staging index, file contents and Git history separately. The scanner can miss sensitive material.
- [ ] Review the [license](LICENSE), [notices](NOTICE), [dependency inventory](DEPENDENCIES.md) and fixture provenance.

## Check the release

- [ ] Reproduce the build with the [pinned compiler](.go-version) and run the applicable [acceptance checks](ACCEPTANCE_SPEC.md).
- [ ] Verify the dependency scan, source isolation checks and report escaping tests. Resolve critical and high findings.
- [ ] Keep CI actions pinned by commit, grant read-only permissions and keep write credentials away from pull-request code.
- [ ] Match every release claim to [recorded evidence](CLAIMS_EVIDENCE.md). Include failed, blocked or unrun checks and disclose the benchmark environment.
- [ ] Record the revision, platform, toolchain and checksum for any binary release.

## Publish and confirm

Use an experimental `0.x` version. Document the supported model, the storage quota gap (`HA-004`) and the limits of automated review. Avoid claims of production support, universal safety or performance superiority.

After publication, verify the README, links and demos from a fresh public clone. Check the [workflow results](https://github.com/C-X1an/taintloom/actions/workflows/verify.yml) for the exact published revision.
