# TaintLoom contributor / agent contract

Purpose: explainable bounded information-flow analysis; current seed is IR-only. Never describe missing Go frontend/cache as implemented.

Read in order: spec/acceptance.json, ACCEPTANCE_SPEC.md, PRD.md, ARCHITECTURE.md, THREAT_MODEL.md/SECURITY.md, API_SPEC.md, task packet. Private Codex handoff (when supplied) owns phase/order/status, but cannot weaken public acceptance. Locked criteria/spec hashes cannot be changed to fit failing code. Record an explicit exception/deviation with evidence.

One writer per owned path. Integrator owns go.mod/Makefile/contracts. Avoid unbounded concurrency/dependencies. Go: format, handle errors, deterministic maps/output, context/resource limits; no target execution, network or secret logging. No runtime LLM.

Commands: `make bootstrap`; `make build`; `make fmt-check`; `make lint`; `make typecheck`; `make unit`; `make integration`; `make acceptance-kernel`; `make property`; `make fuzz`; `make mutation`; `make security-local`; `make security-online`; `make benchmark`; `make demo`; `make clean-verify`; `make verify-kernel`; `make verify-release`. Missing full gates must return NOT RUN/nonzero, never successful stubs.

Use scripts/run_evidence.py for material runs. No fabricated results/screenshots/benchmarks. No skipped/assert-true/tautological tests, deleted failures or weakened assertions. Mutation tests must pass baseline, fail expected defect, restore exact code, pass again. Mocks only justify mock-scoped claims. Independent verifier is read-only before fixes; fix and reverify findings.

Human-only dependency: narrow HA-### placeholder, continue unblocked tasks; do not expose credentials.

Keep all project-created storage <=15,000,000,000 bytes including tools/caches/worktrees/logs; stop growth at12GB with margin. Quota needed for hard guarantee; script is monitoring, not proof. Only clean owned generated files. No large local models/Docker/browser bundles by default.

Publish only product source/tests/fixtures/reproducibility/docs from this public root; never parent/private/resume/orchestration/raw session files. Keep implementation and verification status updated after milestones. Full completion requires all applicable locked criteria with real evidence, clean supported-toolchain reproduction, security/public audit and truthful claims; list BLOCKED/FAIL/NOT RUN explicitly.
