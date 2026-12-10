SHELL := /bin/sh
PYTHON ?= python3
export GOTOOLCHAIN := local
export GOPROXY ?= off
export GOSUMDB ?= off
export GOCACHE ?= $(CURDIR)/.work/cache/go-build
export GOMODCACHE ?= $(CURDIR)/.work/cache/go-mod
export GOPATH ?= $(CURDIR)/.work/cache/gopath
export TMPDIR ?= $(CURDIR)/.work/tmp
export XDG_CACHE_HOME ?= $(CURDIR)/.work/cache/xdg
export GOMAXPROCS := 2
.PHONY: bootstrap build fmt fmt-check lint typecheck unit integration acceptance-kernel acceptance-full property fuzz mutation race security-local security-online benchmark demo demo-source clean-verify verify-kernel verify-release toolchain-check integrity disk
bootstrap:
	@mkdir -p .work/bin .work/cache/go-build .work/cache/go-mod .work/tmp .work/evidence
	$(PYTHON) scripts/bootstrap.py
build: bootstrap
	go build -trimpath -buildvcs=false -o .work/bin/taintloom ./cmd/taintloom
fmt:
	gofmt -w cmd internal
fmt-check:
	$(PYTHON) scripts/fmt_check.py
lint: bootstrap
	go vet ./...
typecheck: bootstrap
	go test ./... -run '^$$'
unit: bootstrap
	go test ./... -count=1 -v
race: bootstrap
	go test -race ./... -count=1
integration: build
	$(PYTHON) -m unittest discover -s tests -p 'test_integration.py' -v
acceptance-kernel: unit integration integrity
property: build
	$(PYTHON) scripts/oracle.py
fuzz: bootstrap
	go test ./internal/flow -run '^$$' -fuzz '^FuzzDecode$$' -fuzztime=10s -parallel=2
mutation: bootstrap
	$(PYTHON) scripts/mutation.py
security-local: integrity
	$(PYTHON) scripts/public_audit.py
security-online: bootstrap
	@command -v govulncheck >/dev/null 2>&1 || { echo 'BLOCKED: govulncheck not found in PATH; install pinned govulncheck and rerun.'; exit 3; }
	govulncheck ./...
benchmark: build
	$(PYTHON) benchmarks/run_benchmarks.py --binary .work/bin/taintloom --out-dir benchmarks/raw
demo: build
	$(PYTHON) scripts/demo.py
demo-source: build
	$(PYTHON) scripts/demo_source.py
acceptance-full: build
	$(PYTHON) evals/run_eval.py --binary .work/bin/taintloom
	$(PYTHON) -m unittest tests/test_acceptance_full.py -v
clean-verify: bootstrap
	$(PYTHON) scripts/clean_verify.py
integrity:
	$(PYTHON) scripts/check_contract.py
disk:
	$(PYTHON) scripts/disk_budget.py --root ..
toolchain-check:
	@test "$$(go env GOVERSION)" = "go$$(cat .go-version)" || { echo 'NOT RUN: release requires exact supported .go-version; compatibility compiler is not release evidence.'; exit 3; }
verify-kernel: bootstrap integrity fmt-check lint typecheck unit race integration property
verify-release: toolchain-check verify-kernel acceptance-full fuzz mutation security-local security-online demo demo-source clean-verify
