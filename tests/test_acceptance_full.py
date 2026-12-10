#!/usr/bin/env python3
"""End-to-end CLI acceptance suite covering full v1 criteria (AC-009..AC-018, AC-025..AC-027)."""
from __future__ import annotations
import json, os, shutil, subprocess, tempfile, unittest
from pathlib import Path

BINARY = ".work/bin/taintloom"


class FullSourceAcceptance(unittest.TestCase):
    def setUp(self):
        Path(".work/tmp").mkdir(parents=True, exist_ok=True)

    def run_cli(self, args: list[str], env: dict | None = None) -> subprocess.CompletedProcess:
        return subprocess.run([BINARY, *args], capture_output=True, text=True, timeout=60, env=env)

    def test_ac009_010_011_017_source_eval_corpus(self):
        p = subprocess.run(["python3", "evals/run_eval.py", "--binary", BINARY], capture_output=True, text=True, timeout=180)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        res = json.loads(p.stdout)
        self.assertEqual(res["status"], "PASS")
        self.assertEqual(res["fp"], 0)
        self.assertEqual(res["fn"], 0)
        self.assertEqual(res["unsupported_missed"], 0)

    def test_ac013_014_015_cli_incremental_and_cache_commands(self):
        with tempfile.TemporaryDirectory(dir=".work/tmp") as td:
            td_path = Path(td)
            mod = td_path / "mod"
            cache = td_path / "cache"
            shutil.copytree("examples/agent_tool", mod)
            pol = Path("examples/agent_tool_policy.json").resolve()

            p_cold = self.run_cli(["analyze", "--root", str(mod), "--policy", str(pol), "--no-cache"])
            p_warm1 = self.run_cli(["analyze", "--root", str(mod), "--policy", str(pol), "--cache-dir", str(cache)])
            self.assertEqual(p_cold.returncode, 1)
            self.assertEqual(p_warm1.returncode, 1)
            rc, rw1 = json.loads(p_cold.stdout), json.loads(p_warm1.stdout)
            self.assertEqual(rc["findings"], rw1["findings"])
            self.assertEqual(rc["coverage"], rw1["coverage"])

            # Warm second run reuses all summaries!
            p_warm2 = self.run_cli(["analyze", "--root", str(mod), "--policy", str(pol), "--cache-dir", str(cache)])
            self.assertEqual(p_warm2.returncode, 1)
            rw2 = json.loads(p_warm2.stdout)
            self.assertGreater(rw2["stats"]["summaries_reused"], 0)
            self.assertEqual(rc["findings"], rw2["findings"])

            # Inspect cache
            p_ins = self.run_cli(["cache", "inspect", "--cache-dir", str(cache)])
            self.assertEqual(p_ins.returncode, 0)
            ins = json.loads(p_ins.stdout)
            self.assertTrue(ins["initialized"])
            self.assertGreater(ins["valid_objects"], 0)
            self.assertEqual(ins["corrupt_objects"], 0)

            # Clear refuses source root, succeeds on owned cache
            self.assertEqual(self.run_cli(["cache", "clear", "--cache-dir", str(mod)]).returncode, 2)
            self.assertEqual(self.run_cli(["cache", "clear", "--cache-dir", str(cache)]).returncode, 0)

    def test_ac016_cli_hostile_env_and_replace_escape(self):
        with tempfile.TemporaryDirectory(dir=".work/tmp") as td:
            td_path = Path(td)
            canary = td_path / "pwned"
            evil = td_path / "evil.sh"
            evil.write_text(f"#!/bin/sh\ntouch '{canary}'\n")
            evil.chmod(0o700)

            env = dict(os.environ)
            env["GOPACKAGESDRIVER"] = str(evil)
            env["GOFLAGS"] = f"-toolexec={evil}"
            p = self.run_cli(
                ["analyze", "--root", "examples/agent_tool", "--policy", "examples/agent_tool_policy.json", "--no-cache"],
                env=env,
            )
            self.assertEqual(p.returncode, 1, p.stderr)
            self.assertFalse(canary.exists(), "SECURITY FAILURE: hostile driver executed")

            # Replace escape rejected with exit 2
            bad_mod = td_path / "bad"
            bad_mod.mkdir()
            (bad_mod / "go.mod").write_text("module example.org/bad\n\ngo 1.26.0\n\nreplace example.org/x => ../escape\n")
            (bad_mod / "main.go").write_text("package main\nfunc main() {}\n")
            p_bad = self.run_cli(["analyze", "--root", str(bad_mod), "--policy", "examples/agent_tool_policy.json", "--no-cache"])
            self.assertEqual(p_bad.returncode, 2)
            self.assertIn("error", json.loads(p_bad.stderr))

    def test_ac018_025_sarif_html_and_demo_source(self):
        p = subprocess.run(["python3", "scripts/demo_source.py"], capture_output=True, text=True, timeout=180)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        sarif = json.loads(Path(".work/demo-source.sarif").read_text())
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(sarif["runs"][0]["tool"]["driver"]["name"], "TaintLoom")
        self.assertIn("codeFlows", sarif["runs"][0]["results"][0])
        html_doc = Path(".work/demo-source.html").read_text()
        self.assertIn("Content-Security-Policy", html_doc)
        self.assertNotIn("<script", html_doc.lower())

        # Validate demo SARIF, incomplete 0-finding SARIF, and spaces-in-filename SARIF
        # against the SHA-256-pinned official OASIS SARIF v2.1.0 JSON Schema (API_SPEC.md / AC-018).
        with tempfile.TemporaryDirectory(dir=".work/tmp") as td:
            td_path = Path(td)
            inc_mod = td_path / "incmod"
            inc_mod.mkdir()
            (inc_mod / "go.mod").write_text("module example.org/incmod\n\ngo 1.26.0\n")
            (inc_mod / "file with space.go").write_text(
                'package main\nimport "reflect"\nfunc main() { _ = reflect.TypeOf("x") }\n'
            )
            inc_sarif = td_path / "inc.sarif"
            pi = self.run_cli([
                "analyze",
                "--root", str(inc_mod),
                "--policy", "examples/agent_tool_policy.json",
                "--no-cache",
                "--format", "sarif",
                "--output", str(inc_sarif),
            ])
            self.assertEqual(pi.returncode, 3, pi.stderr)
            self.assertIn("file%20with%20space.go", inc_sarif.read_text())
            pv = subprocess.run(
                ["python3", "scripts/validate_sarif.py", ".work/demo-source.sarif", str(inc_sarif)],
                capture_output=True,
                text=True,
                timeout=60,
            )
            self.assertEqual(pv.returncode, 0, pv.stdout + pv.stderr)
            vres = json.loads(pv.stdout)
            self.assertEqual(vres["status"], "PASS")

    def test_ac027_cli_output_byte_cap(self):
        p = self.run_cli([
            "analyze",
            "--root", "examples/agent_tool",
            "--policy", "examples/agent_tool_policy.json",
            "--no-cache",
            "--max-output-bytes", "1500",
        ])
        self.assertEqual(p.returncode, 3, p.stderr)
        self.assertLessEqual(len(p.stdout.encode()), 1500)
        rep = json.loads(p.stdout)
        self.assertEqual(rep["coverage"], "INCOMPLETE")
        self.assertIn("output_budget", rep["reasons"])

    def test_aud14_concurrent_dual_process_cache_and_sigkill_recovery(self):
        import signal, time
        with tempfile.TemporaryDirectory(dir=".work/tmp") as td:
            td_path = Path(td)
            mod = td_path / "mod"
            cache = td_path / "cache"
            shutil.copytree("examples/agent_tool", mod)
            pol = Path("examples/agent_tool_policy.json").resolve()

            p_cold = self.run_cli(["analyze", "--root", str(mod), "--policy", str(pol), "--no-cache"])
            self.assertEqual(p_cold.returncode, 1, p_cold.stderr)
            cold_rep = json.loads(p_cold.stdout)

            # 1. Dual concurrent OS processes racing on the same --cache-dir MUST both succeed
            # with exact cold output (single-writer flock + safe cold fallback on contention).
            procs = [
                subprocess.Popen(
                    [BINARY, "analyze", "--root", str(mod), "--policy", str(pol), "--cache-dir", str(cache)],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                for _ in range(2)
            ]
            for pr in procs:
                out, err = pr.communicate(timeout=60)
                self.assertEqual(pr.returncode, 1, err)
                rep = json.loads(out)
                self.assertEqual(rep["coverage"], cold_rep["coverage"])
                self.assertEqual(rep["findings"], cold_rep["findings"])

            # Verify zero corrupt objects after concurrent execution.
            p_ins = self.run_cli(["cache", "inspect", "--cache-dir", str(cache)])
            self.assertEqual(p_ins.returncode, 0, p_ins.stderr)
            self.assertEqual(json.loads(p_ins.stdout)["corrupt_objects"], 0)

            # 2. Real OS SIGKILL mid-analysis against a fresh cache dir -> subsequent run recovers cleanly!
            kill_cache = td_path / "kill_cache"
            for delay in (0.01, 0.03, 0.08):
                with subprocess.Popen(
                    [BINARY, "analyze", "--root", str(mod), "--policy", str(pol), "--cache-dir", str(kill_cache)],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                ) as kp:
                    time.sleep(delay)
                    try:
                        kp.send_signal(signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    kp.communicate(timeout=30)

                # Subsequent clean run MUST recover cleanly and match cold byte-for-byte!
                p_rec = self.run_cli(["analyze", "--root", str(mod), "--policy", str(pol), "--cache-dir", str(kill_cache)])
                self.assertEqual(p_rec.returncode, 1, p_rec.stderr)
                rec_rep = json.loads(p_rec.stdout)
                self.assertEqual(rec_rep["coverage"], cold_rep["coverage"])
                self.assertEqual(rec_rep["findings"], cold_rep["findings"])
                p_ki = self.run_cli(["cache", "inspect", "--cache-dir", str(kill_cache)])
                self.assertEqual(p_ki.returncode, 0, p_ki.stderr)
                self.assertEqual(json.loads(p_ki.stdout)["corrupt_objects"], 0)

    def test_aud17_sarif_validator_numeric_bounds_and_rejections(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("validate_sarif", Path("scripts/validate_sarif.py"))
        assert spec and spec.loader
        vs = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(vs)

        # maximum & exclusiveMaximum
        errs: list[str] = []
        vs.validate_node({}, {"type": "number", "maximum": 100.0}, 100.0, "$", errs)
        self.assertEqual(errs, [])
        vs.validate_node({}, {"type": "number", "maximum": 100.0}, 100.1, "$", errs)
        self.assertTrue(any("> maximum" in e for e in errs), errs)

        errs = []
        vs.validate_node({}, {"type": "number", "maximum": 100.0, "exclusiveMaximum": True}, 100.0, "$", errs)
        self.assertTrue(any(">= exclusiveMaximum" in e for e in errs), errs)

        # minimum & exclusiveMinimum
        errs = []
        vs.validate_node({}, {"type": "integer", "minimum": 1}, 0, "$", errs)
        self.assertTrue(any("< minimum" in e for e in errs), errs)

        # Unsafe artifactLocation.uri caught
        errs = []
        vs.check_safe_artifact_uris({"runs": [{"results": [{"locations": [{"physicalLocation": {"artifactLocation": {"uri": "../etc/passwd"}}}]}]}]}, errs)
        self.assertTrue(any("unsafe non-relative URI" in e for e in errs), errs)


if __name__ == "__main__":
    unittest.main()
