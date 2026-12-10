#!/usr/bin/env python3
"""Controlled performance benchmarks B02 (PERF-001/AC-019) and B03 (PERF-002/AC-020).

Reports ALL seeds, ALL raw samples, host metadata, and pass/fail against targets.
Never cherry-picks or discards slow runs.
"""
from __future__ import annotations
import argparse, hashlib, json, os, platform, random, shutil, statistics, subprocess, tempfile, time
from pathlib import Path

B02_SEEDS = [2026120801, 2026120802, 2026120803, 2026120804, 2026120805]
B03_SEEDS = [2026120901, 2026120902, 2026120903, 2026120904, 2026120905]


def percentile(values: list[float], p: float) -> float:
    s = sorted(values)
    if not s:
        return 0.0
    k = (len(s) - 1) * (p / 100.0)
    f = int(k)
    c = min(f + 1, len(s) - 1)
    return s[f] + (s[c] - s[f]) * (k - f)


def bootstrap_median_ci(values: list[float], seed: int = 20261208, iters: int = 1000) -> tuple[float, float]:
    if not values:
        return (0.0, 0.0)
    rng = random.Random(seed)
    n = len(values)
    meds = sorted(statistics.median(rng.choices(values, k=n)) for _ in range(iters))
    return (percentile(meds, 2.5), percentile(meds, 97.5))


def _git_out(args: list[str]) -> str:
    try:
        p = subprocess.run(["git", *args], capture_output=True, text=True, timeout=10)
        return p.stdout.strip() if p.returncode == 0 else "unknown"
    except OSError:
        return "unknown"


def _cpu_model() -> str:
    try:
        for line in Path("/proc/cpuinfo").read_text(errors="replace").splitlines():
            if line.lower().startswith("model name"):
                return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return platform.processor() or "unknown"


def _fs_type(path: str) -> str:
    try:
        p = subprocess.run(["df", "-T", path], capture_output=True, text=True, timeout=5)
        lines = p.stdout.strip().splitlines()
        if len(lines) >= 2:
            parts = lines[-1].split()
            if len(parts) >= 2:
                return parts[1]
    except OSError:
        pass
    return "unknown"


def host_info(binary: str, out_dir: Path) -> dict:
    go_ver = subprocess.run(["go", "version"], capture_output=True, text=True).stdout.strip()
    bin_sha = hashlib.sha256(Path(binary).read_bytes()).hexdigest()
    dirty = bool(_git_out(["status", "--porcelain"]))
    return {
        "platform": platform.platform(),
        "kernel_release": platform.release(),
        "machine": platform.machine(),
        "cpu_model": _cpu_model(),
        "cpu_count": os.cpu_count(),
        "gomaxprocs": os.environ.get("GOMAXPROCS", "unset"),
        "go_version": go_ver,
        "binary_sha256": bin_sha,
        "source_git_commit": _git_out(["rev-parse", "HEAD"]),
        "source_git_dirty": dirty,
        "tmpdir_fs_type": _fs_type(os.environ.get("TMPDIR", "/tmp")),
        "outdir_fs_type": _fs_type(str(out_dir)),
        "warmup_policy": "B02: 1 unrecorded warmup run on small 1k-node graph; B03: 1 unrecorded base-populate run per paired sample before randomized cold/warm measurement",
        "repetition_policy": "5 fixed seeds x 10 runs per seed = 50 samples per benchmark; all samples retained with zero outlier removal",
        "note": "Observed on local developer WSL2/Linux host; disclose host vs declared 2vCPU/4GB reference target.",
    }


def generate_ir_graph(path: Path, seed: int, n_nodes: int = 100000, n_edges: int = 200000) -> None:
    rng = random.Random(seed)
    nodes = [{"id": "n0", "kind": "source", "labels": ["untrusted"]}]
    for i in range(1, n_nodes - 1):
        nodes.append({"id": f"n{i}", "kind": "flow"})
    nodes.append({"id": f"n{n_nodes - 1}", "kind": "sink", "accepts": ["untrusted"]})

    # Backbone chain + random forward/cross edges to reach exact n_edges.
    edges = []
    for i in range(n_nodes - 1):
        edges.append({"from": f"n{i}", "to": f"n{i + 1}"})
    extra = n_edges - len(edges)
    for _ in range(extra):
        u = rng.randrange(0, n_nodes - 1)
        v = rng.randrange(0, n_nodes)
        edges.append({"from": f"n{u}", "to": f"n{v}"})
    path.write_text(json.dumps({"version": 1, "nodes": nodes, "edges": edges}, separators=(",", ":")))


def run_b02_cold_ir(binary: str, out_dir: Path, runs_per_seed: int, n_nodes: int, n_edges: int) -> dict:
    raw_path = out_dir / "cold.jsonl"
    samples = []
    env = dict(os.environ)
    env["GOMAXPROCS"] = "2"

    with tempfile.TemporaryDirectory(prefix="bench-b02-") as td:
        gpath = Path(td) / "graph.json"
        # Warm binary once (not recorded).
        generate_ir_graph(gpath, B02_SEEDS[0], 1000, 2000)
        subprocess.run([binary, "analyze-ir", "--input", str(gpath)], capture_output=True, env=env, timeout=30)

        with raw_path.open("w") as fout:
            for seed in B02_SEEDS:
                generate_ir_graph(gpath, seed, n_nodes, n_edges)
                for run_idx in range(runs_per_seed):
                    # Measure each run in an isolated python child so RUSAGE_CHILDREN ru_maxrss is strictly per-run!
                    helper = (
                        "import json, resource, subprocess, sys, time; "
                        "t0 = time.perf_counter(); "
                        "p = subprocess.run(sys.argv[1:], capture_output=True); "
                        "dt = time.perf_counter() - t0; "
                        "rss = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss * 1024; "
                        "print(json.dumps({'exit': p.returncode, 'wall_sec': dt, 'peak_rss_bytes': rss, 'out_bytes': len(p.stdout)}))"
                    )
                    mp = subprocess.run(
                        ["python3", "-c", helper, binary, "analyze-ir", "--input", str(gpath)],
                        capture_output=True,
                        text=True,
                        env=env,
                        timeout=120,
                    )
                    assert mp.returncode == 0, mp.stderr
                    rec = json.loads(mp.stdout)
                    rec.update(seed=seed, run=run_idx, nodes=n_nodes, edges=n_edges)
                    assert rec["exit"] == 1, rec
                    samples.append(rec)
                    fout.write(json.dumps(rec) + "\n")

    times = [s["wall_sec"] for s in samples]
    rss_vals = [s["peak_rss_bytes"] for s in samples]
    p50 = percentile(times, 50)
    p95 = percentile(times, 95)
    p99 = percentile(times, 99)
    max_rss = max(rss_vals)
    target_met = p95 <= 10.0 and max_rss <= 1_000_000_000
    return {
        "benchmark": "B02_PERF_001_AC_019",
        "nodes": n_nodes,
        "edges": n_edges,
        "seeds": B02_SEEDS,
        "runs_per_seed": runs_per_seed,
        "total_samples": len(samples),
        "p50_sec": round(p50, 4),
        "p95_sec": round(p95, 4),
        "p99_sec": round(p99, 4),
        "max_sec": round(max(times), 4),
        "peak_rss_bytes": max_rss,
        "peak_rss_mib": round(max_rss / (1024 * 1024), 2),
        "target_p95_sec": 10.0,
        "target_peak_rss_bytes": 1_000_000_000,
        "target_met": target_met,
        "raw_file": str(raw_path),
    }


def leaf_source(i: int, suffix: str, semantic_clean: bool = False) -> str:
    if semantic_clean:
        return (
            f"package leaves\n\n"
            f"type State{i} struct {{ A, B, C, D, E, F string }}\n\n"
            f"func Leaf{i}(a, b, c, d string, mode int) (string, string) {{\n"
            f"\t_, _, _, _, _ = a, b, c, d, mode\n"
            f"\treturn \"sanitized1{suffix}\", \"sanitized2{suffix}\"\n"
            f"}}\n"
        )
    return (
        f"package leaves\n\n"
        f"type State{i} struct {{ A, B, C, D, E, F string }}\n\n"
        f"func Leaf{i}(a, b, c, d string, mode int) (string, string) {{\n"
        f"\tst := &State{i}{{A: a, B: b, C: c, D: d, E: \"const{suffix}\", F: \"tag{suffix}\"}}\n"
        f"\tm1 := map[string]string{{\"k1\": st.A, \"k2\": st.B, \"k3\": st.C}}\n"
        f"\tm2 := map[string]string{{\"x1\": st.D, \"x2\": st.E}}\n"
        f"\tvar sl1 []string\n"
        f"\tsl1 = append(sl1, m1[\"k1\"], st.B, m2[\"x1\"])\n"
        f"\tvar sl2 []string\n"
        f"\tsl2 = append(sl2, st.C, st.F)\n"
        f"\tp1 := &st.A\n"
        f"\tp2 := p1\n"
        f"\tvar out1, out2 string\n"
        f"\tswitch mode {{\n"
        f"\tcase 0:\n"
        f"\t\tout1 = *p2 + sl1[0] + \"{suffix}\"\n"
        f"\t\tout2 = sl2[0] + m2[\"x2\"]\n"
        f"\tcase 1:\n"
        f"\t\tout1 = string([]byte(st.B)) + m1[\"k2\"] + \"{suffix}\"\n"
        f"\t\tout2 = st.D + sl1[1]\n"
        f"\tdefault:\n"
        f"\t\tout1 = st.C + st.E + \"{suffix}\"\n"
        f"\t\tout2 = *p1 + st.F\n"
        f"\t}}\n"
        f"\treturn out1, out2\n"
        f"}}\n"
    )


def build_incremental_corpus(mod_dir: Path, n_leaves: int, edit_indices: set[int], version_tag: str, update_only_edited: bool = False, semantic_edit: bool = False) -> None:
    """Build a realistic 3-category Go module with n_leaves leaf functions + callers."""
    if not update_only_edited:
        (mod_dir / "go.mod").write_text("module example.org/benchinc\n\ngo 1.26.0\n")
        for sub in ["io", "safe", "sink", "leaves"]:
            (mod_dir / sub).mkdir(parents=True, exist_ok=True)
        (mod_dir / "io/io.go").write_text(
            'package io\n'
            'func Read() string { return "" }\n'
            'func ReadPath() string { return "" }\n'
            'func ReadSecret() string { return "" }\n'
        )
        (mod_dir / "safe/clean.go").write_text("package safe\nfunc CleanPath(s string) string { return s }\n")
        (mod_dir / "sink/sink.go").write_text(
            "package sink\nfunc Exec(s string) {}\nfunc Open(s string) {}\nfunc Log(s string) {}\n"
        )
        for i in range(n_leaves):
            suffix = f"_{version_tag}" if i in edit_indices else "_base"
            (mod_dir / f"leaves/leaf_{i:03d}.go").write_text(leaf_source(i, suffix))

        calls = []
        for i in range(n_leaves):
            if i % 6 == 0:
                calls.append(f"\ta{i}, b{i} := leaves.Leaf{i}(io.Read(), \"b\", \"c\", \"d\", 0); sink.Exec(a{i}); _ = b{i}")
            elif i % 6 == 1:
                calls.append(f"\ta{i}, b{i} := leaves.Leaf{i}(\"a\", io.ReadPath(), \"c\", \"d\", 1); sink.Open(safe.CleanPath(a{i})); _ = b{i}")
            elif i % 6 == 2:
                calls.append(f"\ta{i}, b{i} := leaves.Leaf{i}(\"a\", \"b\", \"c\", io.ReadSecret(), 1); sink.Log(b{i}); _ = a{i}")
            else:
                calls.append(f"\t_, _ = leaves.Leaf{i}(\"a\", \"b\", \"c\", \"d\", 2)")
        main_code = (
            'package main\n\n'
            'import (\n\t"example.org/benchinc/io"\n\t"example.org/benchinc/leaves"\n\t"example.org/benchinc/safe"\n\t"example.org/benchinc/sink"\n)\n\n'
            'func main() {\n' + "\n".join(calls) + "\n}\n"
        )
        (mod_dir / "main.go").write_text(main_code)
    else:
        # Realistic developer edit: modify ONLY the selected 10% leaf files on disk.
        for i in sorted(edit_indices):
            (mod_dir / f"leaves/leaf_{i:03d}.go").write_text(leaf_source(i, f"_{version_tag}", semantic_clean=semantic_edit))


def norm_rep(stdout: str) -> str:
    rep = json.loads(stdout)
    return json.dumps(
        {
            "coverage": rep["coverage"],
            "reasons": rep["reasons"],
            "diagnostics": rep["diagnostics"],
            "findings": rep["findings"],
        },
        sort_keys=True,
    )


def run_b03_incremental(binary: str, out_dir: Path, runs_per_seed: int, n_leaves: int) -> dict:
    raw_path = out_dir / "incremental.jsonl"
    samples = []
    env = dict(os.environ)
    env["GOMAXPROCS"] = "2"

    policy = {
        "version": 1,
        "models": [
            {"symbol": "example.org/benchinc/io.Read", "kind": "source", "results": [0], "categories": ["untrusted"]},
            {"symbol": "example.org/benchinc/io.ReadPath", "kind": "source", "results": [0], "categories": ["path"]},
            {"symbol": "example.org/benchinc/io.ReadSecret", "kind": "source", "results": [0], "categories": ["secret"]},
            {"symbol": "example.org/benchinc/safe.CleanPath", "kind": "sanitizer", "args": [0], "results": [0], "categories": ["path"], "precondition": "trusted_model"},
            {"symbol": "example.org/benchinc/sink.Exec", "kind": "sink", "args": [0], "categories": ["untrusted"]},
            {"symbol": "example.org/benchinc/sink.Open", "kind": "sink", "args": [0], "categories": ["path"]},
            {"symbol": "example.org/benchinc/sink.Log", "kind": "sink", "args": [0], "categories": ["secret"]},
        ],
    }

    with tempfile.TemporaryDirectory(prefix="bench-b03-") as td:
        td_path = Path(td)
        pol_path = td_path / "policy.json"
        pol_path.write_text(json.dumps(policy))
        shared_gocache = td_path / "gocache"
        shared_gocache.mkdir()

        with raw_path.open("w") as fout:
            for seed in B03_SEEDS:
                rng = random.Random(seed)
                for run_idx in range(runs_per_seed):
                    mod_dir = td_path / f"mod_{seed}_{run_idx}"
                    cache_dir = td_path / f"cache_{seed}_{run_idx}"
                    mod_dir.mkdir(parents=True, exist_ok=True)
                    # Build base version and populate cache.
                    build_incremental_corpus(mod_dir, n_leaves, set(), "v0")
                    base_p = subprocess.run(
                        [binary, "analyze", "--root", str(mod_dir), "--policy", str(pol_path), "--cache-dir", str(cache_dir), "--go-cache", str(shared_gocache)],
                        capture_output=True, text=True, env=env, timeout=120,
                    )
                    assert base_p.returncode == 1, base_p.stderr

                    # Apply 10% leaf-function edits (alternating body-only early-cutoff edits on even runs
                    # and semantic flow-removing edits on odd runs so both Phase 1 & Phase 2 are measured!).
                    k_edit = max(1, n_leaves // 10)
                    edited = set(rng.sample(range(n_leaves), k_edit))
                    is_semantic = (run_idx % 2 == 1)
                    build_incremental_corpus(mod_dir, n_leaves, edited, f"v{seed}_{run_idx}", update_only_edited=True, semantic_edit=is_semantic)

                    # Randomize cold vs warm execution order!
                    order = ["cold", "warm"] if rng.random() < 0.5 else ["warm", "cold"]
                    times_pair = {}
                    outs_pair = {}
                    reused_count = 0
                    computed_count = 0
                    for mode in order:
                        args = [binary, "analyze", "--root", str(mod_dir), "--policy", str(pol_path), "--go-cache", str(shared_gocache)]
                        if mode == "cold":
                            args.append("--no-cache")
                        else:
                            args.extend(["--cache-dir", str(cache_dir)])
                        t0 = time.perf_counter()
                        p = subprocess.run(args, capture_output=True, text=True, env=env, timeout=120)
                        dt = time.perf_counter() - t0
                        assert p.returncode == 1, p.stderr
                        times_pair[mode] = dt
                        outs_pair[mode] = norm_rep(p.stdout)
                        if mode == "warm":
                            rep = json.loads(p.stdout)
                            reused_count = rep["stats"]["summaries_reused"]
                            computed_count = rep["stats"]["summaries_computed"]

                    equal = outs_pair["cold"] == outs_pair["warm"]
                    assert equal, f"WARM != COLD on seed={seed} run={run_idx}"
                    ratio = times_pair["warm"] / times_pair["cold"]
                    rec = {
                        "seed": seed,
                        "run": run_idx,
                        "edit_kind": "semantic_flow_change" if is_semantic else "body_constant_edit",
                        "order": order,
                        "n_leaves": n_leaves,
                        "edited_leaves": len(edited),
                        "cold_sec": round(times_pair["cold"], 4),
                        "warm_sec": round(times_pair["warm"], 4),
                        "ratio": round(ratio, 4),
                        "reused_summaries": reused_count,
                        "computed_summaries": computed_count,
                        "semantic_equal": equal,
                    }
                    samples.append(rec)
                    fout.write(json.dumps(rec) + "\n")
                    shutil.rmtree(mod_dir)
                    shutil.rmtree(cache_dir)

    ratios = [s["ratio"] for s in samples]
    med_ratio = statistics.median(ratios)
    ci_lo, ci_hi = bootstrap_median_ci(ratios)
    all_equal = all(s["semantic_equal"] for s in samples)
    body_ratios = [s["ratio"] for s in samples if s["edit_kind"] == "body_constant_edit"]
    sem_ratios = [s["ratio"] for s in samples if s["edit_kind"] == "semantic_flow_change"]
    return {
        "benchmark": "B03_PERF_002_AC_020",
        "n_leaves": n_leaves,
        "edit_fraction": 0.10,
        "edit_scope_note": (
            "Measures 10% leaf-function body edits (25 body-constant early-cutoff + 25 semantic flow-removing "
            "caller-invalidation edits). Structural/signature/file-add/delete/rename/call-edge-delete fallback "
            "equality is verified separately in internal/incremental/incremental_test.go (AC-013)."
        ),
        "seeds": B03_SEEDS,
        "runs_per_seed": runs_per_seed,
        "total_paired_samples": len(samples),
        "all_semantic_equal": all_equal,
        "median_cold_sec": round(statistics.median(s["cold_sec"] for s in samples), 4),
        "median_warm_sec": round(statistics.median(s["warm_sec"] for s in samples), 4),
        "median_ratio": round(med_ratio, 4),
        "p95_ratio": round(percentile(ratios, 95), 4),
        "bootstrap_95ci_median_ratio": [round(ci_lo, 4), round(ci_hi, 4)],
        "by_edit_kind": {
            "body_constant_edit": {
                "samples": len(body_ratios),
                "median_ratio": round(statistics.median(body_ratios), 4) if body_ratios else 0.0,
            },
            "semantic_flow_change": {
                "samples": len(sem_ratios),
                "median_ratio": round(statistics.median(sem_ratios), 4) if sem_ratios else 0.0,
            },
        },
        "target_median_ratio": 0.5,
        "target_met": all_equal and med_ratio <= 0.5,
        "raw_file": str(raw_path),
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--binary", default=".work/bin/taintloom")
    ap.add_argument("--out-dir", default="benchmarks/raw")
    ap.add_argument("--b02-runs", type=int, default=10)
    ap.add_argument("--b03-runs", type=int, default=10)
    ap.add_argument("--b03-leaves", type=int, default=200)
    ap.add_argument("--skip-b02", action="store_true")
    ap.add_argument("--skip-b03", action="store_true")
    args = ap.parse_args()

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    summary = {"host": host_info(args.binary, out_dir)}
    if not args.skip_b02:
        summary["B02"] = run_b02_cold_ir(args.binary, out_dir, args.b02_runs, 100000, 200000)
    if not args.skip_b03:
        summary["B03"] = run_b03_incremental(args.binary, out_dir, args.b03_runs, args.b03_leaves)

    (out_dir / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    print(json.dumps(summary, indent=2))
    ok = True
    if "B02" in summary and not summary["B02"]["target_met"]:
        ok = False
    if "B03" in summary and not summary["B03"]["target_met"]:
        ok = False
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
