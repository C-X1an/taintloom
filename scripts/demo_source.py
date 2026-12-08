#!/usr/bin/env python3
"""Real Go source 2-minute & 5-minute demonstration (FR-008, UX-001, AC-018, AC-025)."""
from __future__ import annotations
import json, os, shutil, subprocess, tempfile
from pathlib import Path


def run_cli(binary: str, args: list[str], expect: set[int]) -> subprocess.CompletedProcess:
    p = subprocess.run([binary, *args], capture_output=True, text=True, timeout=60)
    assert p.returncode in expect, (
        f"unexpected exit {p.returncode} (want {expect})\nargs={args}\nstderr={p.stderr[:1000]}"
    )
    return p


def norm_semantic(rep: dict) -> dict:
    return {
        "coverage": rep["coverage"],
        "reasons": rep["reasons"],
        "diagnostics": rep["diagnostics"],
        "findings": rep["findings"],
    }


def main() -> None:
    root = Path.cwd()
    binary = str(root / ".work/bin/taintloom")
    work = root / ".work"
    work.mkdir(parents=True, exist_ok=True)
    src_example = root / "examples/agent_tool"
    policy = str(root / "examples/agent_tool_policy.json")

    # --- 2-minute flow Step 1: Analyze real Go agent tool (JSON, SARIF, HTML, explain) ---
    json_out = work / "demo-source.json"
    sarif_out = work / "demo-source.sarif"
    html_out = work / "demo-source.html"
    cache_dir = work / "demo-cache"
    if cache_dir.exists():
        shutil.rmtree(cache_dir)

    p1 = run_cli(
        binary,
        ["analyze", "--root", str(src_example), "--policy", policy, "--cache-dir", str(cache_dir), "--format", "json", "--output", str(json_out)],
        {1},
    )
    rep1 = json.loads(json_out.read_text())
    assert rep1["coverage"] == "COMPLETE", rep1
    cats = sorted(f["category"] for f in rep1["findings"])
    assert cats == ["secret", "untrusted"], f"expected [secret, untrusted], got {cats}"

    run_cli(
        binary,
        ["analyze", "--root", str(src_example), "--policy", policy, "--cache-dir", str(cache_dir), "--format", "sarif", "--output", str(sarif_out)],
        {1},
    )
    sarif = json.loads(sarif_out.read_text())
    assert sarif["version"] == "2.1.0" and len(sarif["runs"][0]["results"]) == 2

    run_cli(
        binary,
        ["analyze", "--root", str(src_example), "--policy", policy, "--cache-dir", str(cache_dir), "--format", "html", "--output", str(html_out)],
        {1},
    )
    assert "TaintLoom Information-Flow Analysis Report" in html_out.read_text()

    fid = rep1["findings"][0]["id"]
    p_exp = run_cli(binary, ["explain", "--report", str(json_out), "--finding", fid], {0})
    assert fid in p_exp.stdout and "Witness" in p_exp.stdout

    # --- 2-minute flow Steps 2 & 3 + 5-minute walkthrough on disposable copy ---
    with tempfile.TemporaryDirectory(prefix="demo-walk-", dir=work / "tmp") as td:
        td_path = Path(td)
        mod = td_path / "agent_tool"
        wcache = td_path / "cache"
        shutil.copytree(src_example, mod)

        # Cold baseline
        cold1 = json.loads(run_cli(binary, ["analyze", "--root", str(mod), "--policy", policy, "--no-cache"], {1}).stdout)
        # Populate warm cache
        warm1 = json.loads(run_cli(binary, ["analyze", "--root", str(mod), "--policy", policy, "--cache-dir", str(wcache)], {1}).stdout)
        assert norm_semantic(cold1) == norm_semantic(warm1)

        # Step 2: Add modelled ValidateCommand wrapper around req.Command -> untrusted stops, secret remains!
        main_go = mod / "main.go"
        text = main_go.read_text()
        main_go.write_text(text.replace("sink.ExecCommand(req.Command)", "sink.ExecCommand(safe.ValidateCommand(req.Command))"))
        warm2 = json.loads(run_cli(binary, ["analyze", "--root", str(mod), "--policy", policy, "--cache-dir", str(wcache)], {1}).stdout)
        cold2 = json.loads(run_cli(binary, ["analyze", "--root", str(mod), "--policy", policy, "--no-cache"], {1}).stdout)
        assert norm_semantic(warm2) == norm_semantic(cold2)
        assert [f["category"] for f in warm2["findings"]] == ["secret"], warm2["findings"]
        assert warm2["stats"]["summaries_reused"] > 0, "expected unaffected summaries reused on warm edit"

        # Step 3: Remove remaining secret sink AND add an unknown dynamic interface call -> exit 3 INCOMPLETE with 0 findings!
        main_go.write_text(
            'package main\n'
            'type DynamicPlugin interface { Run(s string) string }\n'
            'func callUnknown(p DynamicPlugin, s string) string { return p.Run(s) }\n'
            'func main() { _ = callUnknown }\n'
        )
        inc_html = work / "demo-source-incomplete.html"
        p_inc = run_cli(
            binary,
            ["analyze", "--root", str(mod), "--policy", policy, "--cache-dir", str(wcache), "--format", "json"],
            {3},
        )
        rep_inc = json.loads(p_inc.stdout)
        assert rep_inc["coverage"] == "INCOMPLETE" and rep_inc["findings"] == [] and "unsupported:dynamic_call" in rep_inc["reasons"]
        run_cli(
            binary,
            ["analyze", "--root", str(mod), "--policy", policy, "--cache-dir", str(wcache), "--format", "html", "--output", str(inc_html)],
            {3},
        )
        assert "INCOMPLETE" in inc_html.read_text()

        # 5-minute walkthrough: corrupt cache object -> automatic quarantine & cold recompute!
        obj_dir = wcache / "v1/objects"
        objs = list(obj_dir.glob("*.json"))
        assert objs, "expected cached objects"
        objs[0].write_bytes(b"CORRUPTED_BYTES")
        rec = json.loads(run_cli(binary, ["analyze", "--root", str(mod), "--policy", policy, "--cache-dir", str(wcache)], {3}).stdout)
        assert norm_semantic(rec) == norm_semantic(rep_inc)

        # 5-minute walkthrough: cut work budget -> exit 3 INCOMPLETE with work_budget!
        shutil.rmtree(mod)
        shutil.copytree(src_example, mod)
        p_bud = run_cli(binary, ["analyze", "--root", str(mod), "--policy", policy, "--no-cache", "--max-work", "5"], {3})
        rep_bud = json.loads(p_bud.stdout)
        assert rep_bud["coverage"] == "INCOMPLETE" and "work_budget" in rep_bud["reasons"]

    summary = {
        "status": "PASS",
        "artifacts": [str(json_out.name), str(sarif_out.name), str(html_out.name), "demo-source-incomplete.html"],
        "initial_findings": cats,
        "after_wrapper_findings": ["secret"],
        "incomplete_zero_findings_exit": 3,
        "walkthrough_verified": ["cold_vs_warm_leaf_edit", "sanitizer_category_specificity", "unknown_dynamic_call_incomplete", "cache_corruption_recovery", "work_budget_incomplete"],
    }
    (work / "demo-source-summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    print(json.dumps(summary))


if __name__ == "__main__":
    main()
