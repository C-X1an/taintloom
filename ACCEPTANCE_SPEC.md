# Locked acceptance specification

acceptance_spec_locked: true
version: 1.0.0

Canonical behavioral definitions are spec/acceptance.json; this readable table is its review copy. Core criteria do not imply full product completion. Criteria may be strengthened, never silently weakened or removed. An erroneous criterion needs a preserved TEST_SPEC_EXCEPTION_<ID>.md and independent review. Targets remain targets until measured.

| ID | Parent | Precondition | Input | Behavior | Expected | Tolerance | Level | Evidence | Milestone |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| AC-001 | FR-001 | valid minimal graph | source -> sink | flow present | one labelled finding | zero semantic error | unit/contract | raw go test | core |
| AC-002 | FR-002 | two source categories | category-specific sanitizer | only matching category blocked | other category still reaches sink | exact | unit/negative control | raw test + mutant | core |
| AC-003 | FR-003 | diamond graph with shuffled order | equivalent shuffled node/edge arrays | canonical shortest path | byte-identical normalized result | exact | property | permutation corpus | core |
| AC-004 | FR-002 | cyclic graph | reachable sink behind cycle | finite fixed point | terminates; matches independent reachability | exact | unit/property | oracle manifest | core |
| AC-005 | FR-006 | unknown node in analysis graph | unknown effect | mark analysis incomplete even without a finding | INCOMPLETE plus reason | zero silent omission | acceptance | JSON/exit evidence | core |
| AC-006 | REL-001 | valid larger graph | tiny work budget or cancelled context | stop without safe claim | INCOMPLETE with reason; valid partial findings allowed | bounded work | unit/acceptance | raw tests | core |
| AC-007 | SEC-003 | untrusted JSON | duplicate/unknown fields, duplicate IDs, missing endpoint, malformed enum, oversized/nested input | reject | exit 2; no success JSON | exact | contract/fuzz | failure corpus | core |
| AC-008 | FR-003 | flow result | all witness steps | validate source/category/sink and edges | no fabricated step or sanitizer-crossing | exact | independent property | witness checker | core |
| AC-009 | FR-004 | original Go fixture module | real source files incl assignment/phi/calls | load and lower SSA | expected source-level findings, real locations | exact fixture labels | integration | source fixture run | full |
| AC-010 | FR-005 | cross-function recursive fixture | argument/result flow | SCC summary fixed point | expected cross-function result without cross-return confusion | exact supported abstraction | integration/property | summary corpus | full |
| AC-011 | FR-005 | struct/map/slice/interface fixtures | aliases and known dynamic calls | apply declared conservative abstraction | expected flows or explicit incompleteness | no silent unsupported | integration | heap/call fixtures | full |
| AC-012 | FR-006 | unsupported real Go fixtures | reflection, unsafe, cgo, assembly, channel/goroutine without model | report unsupported coverage | INCOMPLETE; no safe claim | all enumerated features | security/acceptance | source diagnostics | full |
| AC-013 | FR-007 | populated incremental cache | function deletion, call-edge deletion, rename, sanitizer edit | invalidate reverse old+new dependencies | warm == cold normalized results | exact | property/integration | 1000 seeded edit traces | full |
| AC-014 | FR-007 | cached source | policy, toolchain, build tags, dependency or model changes | invalidate appropriate/full scope | warm == cold; analysis identity changes | exact | integration | cache-key traces | full |
| AC-015 | REL-002 | cache publication in progress | kill process at publication steps; corrupt cached bytes | recover or recompute | no corrupt/partial reuse or misleading success | exact | fault injection | crash matrix | full |
| AC-016 | SEC-001 | adversarial module | driver env, go:generate, cgo, replace escape, symlink escape, network attempt | refuse or isolate loader | no target execution/network/outside writes | zero forbidden observed events | system/security | OS-observed canary suite | full |
| AC-017 | FR-009 | fully qualified policy models | same function basename in unrelated package | resolve exact symbol and positions | unrelated function not sanitizer/source by accident | exact | contract/security | paired model corpus | full |
| AC-018 | FR-008 | synthetic valid results | JSON/SARIF/HTML rendering and hostile strings | validate schema/escape content | no executable injected markup; incomplete visible | schema exact; keyboard audit | E2E/security | renderer test + real screenshot | full |
| AC-019 | PERF-001 | declared 2vCPU/4GB host | 100k nodes/200k edges/one origin | cold solve | <=10s and <=1GB peak RSS | 5 seeds x10 runs; p95 time | performance | raw runs + environment | full |
| AC-020 | PERF-002 | cold/warm source corpus | 10% leaf-function edits | reuse unaffected summaries | exact result equality and median ratio <=0.5 | report all seeds; no cherry-pick | performance/integration | paired raw samples | full |
| AC-021 | NFR-003 | clean checkout and verified current toolchain | bootstrap/verify/demo/teardown | reproduce from public materials | all implemented gates pass; full release all full gates pass | no undocumented deps | clean-environment | command manifest | full |
| AC-022 | SEC-004 | public release staging tree/history | content and metadata audit | allowlist source/tests/docs only | no private artifacts or secrets found; residual scan limits disclosed | zero identified leaks | release/security | release inventory | full |
| AC-023 | NFR-002 | owned development root | normal builds, worktrees, caches and logs | budget/preflight/inventory | <=15e9 bytes; growth stop at12e9; no uncounted project paths | hard guarantee requires OS quota | system/operational | disk inventory + quota evidence | full |
| AC-024 | NFR-003 | critical invariant tests | targeted mutation protocol | good pass / bad fail / restore pass | all declared mutants caught for expected reason | zero survivor without resolution | mutation | machine captured mutation ledger | core/full |
| AC-025 | UX-001 | real source demo and static report | reviewer follows 30s/2min/5min flows | understand finding and limitation | commands work offline; no fabricated screenshots | all three declared reviewer flows; no fabricated execution | manual protocol + E2E | demo recording | full |
| AC-026 | SEC-002 | empty finding list in partial run | render and exit | coverage dominates safety interpretation | INCOMPLETE; exit3; never safe wording | exact | acceptance/negative control | CLI result | core |
| AC-027 | FR-008 | output would exceed cap | long witnesses/many findings | cap report deterministically | INCOMPLETE/output_budget; <=16MiB | exact byte ceiling | stress/security | output cap run | full |
| AC-028 | NFR-003 | candidate release | independent read-only verifier findings before fixes | triage/fix/retest | no unresolved critical/high defects; disclose correlated-review limits | scope-aware | adversarial review | dated findings plus reruns | full |
