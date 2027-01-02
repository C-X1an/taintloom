# Benchmarks

[All docs](docs/README.md) · [Evaluation methods](EVALUATION.md) · [Verification report](VERIFICATION_REPORT.md) · [Raw data](benchmarks/raw)

How long does a large graph take to solve? After a Go edit, how much work can be reused without changing the result? These are separate experiments on synthetic workloads.

## Cold graph analysis

**B02 · 100,000 nodes · 200,000 edges · one origin**

The graph solver ran in a separate process for each sample. After a small 1,000-node warmup, the runner measured ten runs for each of five seeds and kept all 50 samples.

| Median | p95 | p99 | Maximum | Peak RSS |
| ---: | ---: | ---: | ---: | ---: |
| 0.5775 s | **0.6762 s** | 0.6886 s | 0.6941 s | **188.39 MiB** |

Both p95 time and peak resident memory were below the numerical targets of 10 seconds and 1 GB on the [measured host](#measurement-conditions). These timings cover explicit graph analysis. They exclude Go module loading and summary construction.

[All 50 graph runs](benchmarks/raw/cold.jsonl) · [Protocol and seeds](benchmarks/raw/summary.json)

## Incremental edits

**B03 · 200 leaf functions · 20 edited per pair · 50 pairs**

The runner populated a cache, edited the module and ran warm and cold analysis in randomized order. **All 50 pairs agreed** on coverage, reasons, diagnostics and findings, including witness paths. Warm runs reused 192 or 193 of 213 summaries.

![Distribution of warm time divided by cold time. Constant edits had a median ratio of 0.3020 and flow changes 0.3658. Individual samples appear on both sides of the 0.50 median target.](docs/assets/edits.svg)

| Edit | Pairs | Median warm/cold |
| --- | ---: | ---: |
| Change body constants without changing the flow | 25 | 0.3020 |
| Remove a flow and invalidate affected callers | 25 | 0.3658 |
| **Both edit types** | **50** | **0.3525** |

The median warm run took **0.1096 s** and the median cold run took **0.3224 s**. The runner computes a ratio for each pair before taking the median. The bootstrap 95% interval for that median was **0.3337–0.3750**. The p95 ratio was 0.5196. The 0.50 target applies to the median.

[All 50 pairs](benchmarks/raw/incremental.jsonl) · [Structural edit tests](internal/incremental/incremental_test.go)

## Measurement conditions

| Field | Recorded value |
| --- | --- |
| Revision | [`b7589ab`](https://github.com/C-X1an/taintloom/commit/b7589ab5d35ba72aa336196e0acb8c101214c1b7) · clean tree · [binary digest](benchmarks/raw/summary.json) |
| Environment | Go 1.27.4 on WSL2 Linux x86-64, `GOMAXPROCS=2` |
| Hardware | Intel Core i9-13900H, 20 logical CPUs, 16 GB host memory |
| Storage | Linux ext4 for execution and temporary files, 9p for the results directory |
| Sampling | Five seeds per workload, ten repetitions each, no discarded outliers |

The [reference target](ACCEPTANCE_SPEC.md) calls for 2 vCPUs and 4 GB. The measured host had more resources. `GOMAXPROCS=2` limits Go parallelism without enforcing that host configuration. Storage location can affect timings, particularly under `/mnt/c` in WSL2. These data describe the recorded workloads and host only.

## Repeat the benchmarks

After [setup](README.md#quick-start), use an isolated output directory to preserve the published samples.

```sh
make build
GOMAXPROCS=2 TMPDIR="$PWD/.work/tmp" \
  python3 benchmarks/run_benchmarks.py \
  --binary .work/bin/taintloom --out-dir .work/benchmarks
```

The [runner](benchmarks/run_benchmarks.py) writes `cold.jsonl`, `incremental.jsonl` and `summary.json`. The Makefile's `make benchmark` target writes directly to the tracked `benchmarks/raw/` directory. Use it only when intentionally refreshing the evidence.
