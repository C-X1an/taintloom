#!/usr/bin/env python3
"""Independent source-level labelled corpus evaluator (B04, T032, AC-009/010/011/012/017)."""
from __future__ import annotations
import argparse, json, subprocess, tempfile
from pathlib import Path

POLICY = {
    "version": 1,
    "models": [
        {"symbol": "example.org/eval/src.ReadInput", "kind": "source", "results": [0], "categories": ["untrusted", "path"]},
        {"symbol": "example.org/eval/src.ReadSecret", "kind": "source", "results": [0], "categories": ["secret"]},
        {"symbol": "example.org/eval/safe.CleanPath", "kind": "sanitizer", "args": [0], "results": [0], "categories": ["path"], "precondition": "trusted_model"},
        {"symbol": "example.org/eval/sink.Exec", "kind": "sink", "args": [0], "categories": ["untrusted"]},
        {"symbol": "example.org/eval/sink.SQL", "kind": "sink", "args": [0], "categories": ["untrusted"]},
        {"symbol": "example.org/eval/sink.HTTPGet", "kind": "sink", "args": [0], "categories": ["untrusted"]},
        {"symbol": "example.org/eval/sink.OpenFile", "kind": "sink", "args": [0], "categories": ["path"]},
        {"symbol": "example.org/eval/sink.ExportLog", "kind": "sink", "args": [0], "categories": ["secret"]},
    ],
}

SHARED_FILES = {
    "go.mod": "module example.org/eval\n\ngo 1.26.0\n",
    "src/src.go": 'package src\nfunc ReadInput() string { return "" }\nfunc ReadSecret() string { return "" }\n',
    "safe/clean.go": "package safe\nfunc CleanPath(s string) string { return s }\n",
    "other/clean.go": "package other\nfunc CleanPath(s string) string { return s }\n",
    "sink/sink.go": (
        "package sink\n"
        "func Exec(s string) {}\n"
        "func SQL(q string) {}\n"
        "func SQLParam(tmpl string, arg string) {}\n"
        "func HTTPGet(url string) {}\n"
        "func OpenFile(p string) {}\n"
        "func ExportLog(s string) {}\n"
    ),
}

CASE_MAINS = {
    "E01_direct_exec_pos": 'package main\nimport ("example.org/eval/src"; "example.org/eval/sink")\nfunc main() { sink.Exec(src.ReadInput()) }\n',
    "E02_direct_exec_neg": 'package main\nimport "example.org/eval/sink"\nfunc main() { sink.Exec("ls -la") }\n',
    "E03_sql_concat_pos": 'package main\nimport ("example.org/eval/src"; "example.org/eval/sink")\nfunc main() { q := "SELECT * FROM t WHERE id=" + src.ReadInput(); sink.SQL(q) }\n',
    "E04_sql_param_neg": 'package main\nimport ("example.org/eval/src"; "example.org/eval/sink")\nfunc main() { sink.SQLParam("SELECT * FROM t WHERE id=?", src.ReadInput()) }\n',
    "E05_http_ssrf_pos": 'package main\nimport ("example.org/eval/src"; "example.org/eval/sink")\nfunc main() { sink.HTTPGet("https://" + src.ReadInput()) }\n',
    "E06_http_const_neg": 'package main\nimport "example.org/eval/sink"\nfunc main() { sink.HTTPGet("https://example.org/health") }\n',
    "E07_secret_log_pos": 'package main\nimport ("example.org/eval/src"; "example.org/eval/sink")\nfunc main() { sink.ExportLog(src.ReadSecret()) }\n',
    "E08_secret_wrong_cat_neg": 'package main\nimport ("example.org/eval/src"; "example.org/eval/sink")\nfunc main() { sink.ExportLog(src.ReadInput()) }\n',
    "E09_sanitizer_path_neg": 'package main\nimport ("example.org/eval/src"; "example.org/eval/safe"; "example.org/eval/sink")\nfunc main() { sink.OpenFile(safe.CleanPath(src.ReadInput())) }\n',
    "E10_sanitizer_cross_cat_pos": 'package main\nimport ("example.org/eval/src"; "example.org/eval/safe"; "example.org/eval/sink")\nfunc main() { sink.Exec(safe.CleanPath(src.ReadInput())) }\n',
    "E11_basename_confusion_pos": 'package main\nimport ("example.org/eval/src"; "example.org/eval/other"; "example.org/eval/sink")\nfunc main() { sink.OpenFile(other.CleanPath(src.ReadInput())) }\n',
    "E12_cross_return_clean_neg": 'package main\nimport ("example.org/eval/src"; "example.org/eval/sink")\nfunc id(x string) string { return x }\nfunc main() { _ = id(src.ReadInput()); sink.Exec(id("const")) }\n',
    "E13_mutual_recursion_pos": 'package main\nimport ("example.org/eval/src"; "example.org/eval/sink")\nfunc a(n int, s string) string { if n <= 0 { return s }; return b(n-1, s) }\nfunc b(n int, s string) string { if n <= 0 { return "" }; return a(n-1, s) }\nfunc main() { sink.ExportLog(a(3, src.ReadSecret())) }\n',
    "E14_struct_field_clean_neg": 'package main\nimport ("example.org/eval/src"; "example.org/eval/sink")\ntype Box struct { Dirty, Clean string }\nfunc mk(x string) *Box { return &Box{Dirty: x, Clean: "ok"} }\nfunc main() { bx := mk(src.ReadInput()); sink.OpenFile(bx.Clean) }\n',
    "E15_interface_rta_pos": 'package main\nimport ("example.org/eval/src"; "example.org/eval/sink")\ntype Runner interface { Go(string) }\ntype R struct{}\nfunc (R) Go(s string) { sink.Exec(s) }\nfunc main() { var r Runner = R{}; r.Go(src.ReadInput()) }\n',
    "E16_unsupported_reflect_inc": 'package main\nimport "reflect"\nfunc main() { _ = reflect.TypeOf("x").String() }\n',
    "E17_unsupported_unsafe_inc": 'package main\nimport "unsafe"\nfunc main() { x := 1; _ = unsafe.Pointer(&x) }\n',
    "E18_unsupported_cgo_inc": 'package main\nimport "C"\nfunc main() {}\n',
    "E19_unsupported_channel_inc": 'package main\nfunc main() { c := make(chan int, 1); c <- 1; _ = <-c }\n',
    "E20_unsupported_goroutine_inc": 'package main\nfunc work() {}\nfunc main() { go work() }\n',
    "E21_unsupported_assembly_inc": 'package main\nfunc asmStub(x int) int\nfunc main() { _ = asmStub(1) }\n',
}

CASE_EXTRA_FILES = {
    "E21_unsupported_assembly_inc": {
        "asm_stub.s": "// stub assembly file for AC-012 unsupported:assembly evaluation\n",
    },
}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--binary", default=".work/bin/taintloom")
    ap.add_argument("--out", default=".work/eval-results.json")
    args = ap.parse_args()

    labels_doc = json.loads((Path(__file__).resolve().parent / "labels.json").read_text())
    cases = labels_doc["cases"]
    tp = fp = fn = tn = unsupported_ok = unsupported_fail = 0
    rows = []
    failures = []

    with tempfile.TemporaryDirectory(prefix="taintloom-eval-") as td:
        td_path = Path(td)
        pol_path = td_path / "policy.json"
        pol_path.write_text(json.dumps(POLICY))

        for c in cases:
            cid = c["id"]
            mod_dir = td_path / cid
            for rel, body in SHARED_FILES.items():
                fp_out = mod_dir / rel
                fp_out.parent.mkdir(parents=True, exist_ok=True)
                fp_out.write_text(body)
            (mod_dir / "main.go").write_text(CASE_MAINS[cid])
            for rel, body in CASE_EXTRA_FILES.get(cid, {}).items():
                ep = mod_dir / rel
                ep.parent.mkdir(parents=True, exist_ok=True)
                ep.write_text(body)

            p = subprocess.run(
                [args.binary, "analyze", "--root", str(mod_dir), "--policy", str(pol_path), "--no-cache"],
                capture_output=True,
                text=True,
                timeout=60,
            )
            ok = p.returncode == c["expected_exit"]
            rep = json.loads(p.stdout) if p.stdout.strip() else {}
            cov = rep.get("coverage")
            findings = rep.get("findings", [])
            nfind = len(findings)
            reasons = rep.get("reasons", [])

            if cov != c["expected_coverage"] or nfind != c["expected_findings"]:
                ok = False
            if c.get("expected_reason") and c["expected_reason"] not in reasons:
                ok = False

            # AUD-15: Independently assert finding category, sink symbol, real .go source locations,
            # and witness invariants on every positive finding!
            witness_errors: list[str] = []
            if c["kind"] == "positive" and nfind >= 1:
                for finding in findings:
                    if finding.get("category") != c["category"]:
                        witness_errors.append(f"category {finding.get('category')!r} != {c['category']!r}")
                    if c.get("expected_sink") and finding.get("sink", {}).get("symbol") != c["expected_sink"]:
                        witness_errors.append(f"sink {finding.get('sink', {}).get('symbol')!r} != {c['expected_sink']!r}")
                    for ep_name in ("source", "sink"):
                        ep_obj = finding.get(ep_name, {})
                        if not str(ep_obj.get("file", "")).endswith(".go") or ep_obj.get("line", 0) < 1 or ep_obj.get("col", 0) < 1:
                            witness_errors.append(f"invalid {ep_name} span: {ep_obj}")
                    witness = finding.get("witness", [])
                    if len(witness) < 2:
                        witness_errors.append(f"witness too short: {len(witness)}")
                    else:
                        if witness[0].get("kind") != "source" or witness[-1].get("kind") != "sink":
                            witness_errors.append(f"witness endpoints invalid: {witness[0].get('kind')}..{witness[-1].get('kind')}")
                        for st in witness:
                            if not str(st.get("file", "")).endswith(".go") or st.get("line", 0) < 1 or st.get("col", 0) < 1:
                                witness_errors.append(f"invalid witness step span: {st}")
                if witness_errors:
                    ok = False

            if c["kind"] == "positive":
                if nfind >= 1 and not witness_errors:
                    tp += 1
                else:
                    fn += 1
            elif c["kind"] == "negative":
                if nfind == 0:
                    tn += 1
                else:
                    fp += 1
            else:
                if ok:
                    unsupported_ok += 1
                else:
                    unsupported_fail += 1

            row = {
                "id": cid,
                "kind": c["kind"],
                "category": c["category"],
                "exit": p.returncode,
                "coverage": cov,
                "findings": nfind,
                "reasons": reasons,
                "witness_errors": witness_errors,
                "pass": ok,
            }
            rows.append(row)
            if not ok:
                failures.append({"case": c, "observed": row, "stderr": p.stderr[:500]})

    result = {
        "status": "PASS" if not failures else "FAIL",
        "corpus": labels_doc["corpus"],
        "scope_note": labels_doc["scope_note"],
        "total_cases": len(cases),
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "unsupported_detected": unsupported_ok,
        "unsupported_missed": unsupported_fail,
        "precision": tp / (tp + fp) if (tp + fp) else 1.0,
        "recall": tp / (tp + fn) if (tp + fn) else 1.0,
        "failures": failures,
        "rows": rows,
    }
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps({k: v for k, v in result.items() if k != "rows"}, indent=2))
    return 0 if not failures else 1


if __name__ == "__main__":
    raise SystemExit(main())
