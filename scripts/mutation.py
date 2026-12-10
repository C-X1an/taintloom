#!/usr/bin/env python3
"""Run actual pass/fail/restore controls in a disposable owned copy (AC-024)."""
from __future__ import annotations
import hashlib, json, os, shutil, subprocess, tempfile
from pathlib import Path

MUTANTS = [
    (
        'M01',
        'internal/flow/solve.go',
        './internal/flow',
        'TestCategorySanitization',
        'node.Kind == "sanitize" && contains(node.Cleans, category)',
        'node.Kind == "sanitize" && !contains(node.Cleans, category)',
        'category sanitization',
    ),
    (
        'M02',
        'internal/flow/solve.go',
        './internal/flow',
        'TestUnknownIncomplete',
        'if nodes[id].Kind == "unknown" {',
        'if false && nodes[id].Kind == "unknown" {',
        'unknown coverage',
    ),
    (
        'M03',
        'internal/flow/solve.go',
        './internal/flow',
        'TestBudget',
        'if r.Work >= maxWork {',
        'if false && r.Work >= maxWork {',
        'budget:',
    ),
    (
        'M04',
        'internal/flow/solve.go',
        './internal/flow',
        'TestSourceSeed',
        'if source.Kind != "source" {',
        'if source.Kind == "source" {',
        'source seed lost',
    ),
    (
        'M05',
        'internal/flow/solve.go',
        './internal/flow',
        'TestSinkCategory',
        'len(node.Accepts) == 0 || contains(node.Accepts, category)',
        'len(node.Accepts) == 0 || !contains(node.Accepts, category)',
        'sink category',
    ),
    (
        'M06',
        'internal/incremental/invalidate.go',
        './internal/incremental',
        'TestSeeded1000EditTracesInvalidationAC013',
        'if !existed || of.BodyHash != nf.BodyHash || !equalStringSlices(of.DepsOut, nf.DepsOut) {',
        'if !existed || of.BodyHash != nf.BodyHash {',
        'WARM != COLD',
    ),
    (
        'M07',
        'internal/incremental/invalidate.go',
        './internal/incremental',
        'TestSeeded1000EditTracesInvalidationAC013',
        'for head := 0; head < len(queue); head++ {\n\t\tcur := queue[head]\n\t\tfor _, caller := range revAdj[cur] {\n\t\t\tenqueue(caller)\n\t\t}\n\t}',
        'if false {\n\t\tfor head := 0; head < len(queue); head++ {\n\t\t\tcur := queue[head]\n\t\t\tfor _, caller := range revAdj[cur] {\n\t\t\t\tenqueue(caller)\n\t\t\t}\n\t\t}\n\t}',
        'WARM != COLD',
    ),
    (
        'M08',
        'internal/incremental/cache.go',
        './internal/incremental',
        'TestEnvAndPolicyInvalidationAC014',
        'PolicySHA256:        pol.SHA256(),',
        'PolicySHA256:        "ignored",',
        'policy change did not change EnvIdentity',
    ),
    (
        'M09',
        'internal/frontend/snapshot.go',
        './internal/frontend',
        'TestHostileModuleSecurityCanariesAC016',
        'return nil, fmt.Errorf("%w: replace target %q escapes root", ErrReplaceEscape, target)',
        '_ = target // mutated: skip replace escape check',
        'expected ErrReplaceEscape',
    ),
    (
        'M10',
        'internal/incremental/invalidate.go',
        './internal/incremental',
        'TestFastPathEarlyCutoffAndFallbackWarmEqualsCold',
        'if newSum == nil || oldSum == nil || len(newSum.Diagnostics) > 0 || !summaryInterfaceEqual(oldSum, newSum) {',
        'if newSum == nil || oldSum == nil || len(newSum.Diagnostics) > 0 || (false && !summaryInterfaceEqual(oldSum, newSum)) {',
        'WARM != COLD',
    ),
    (
        'M11',
        'internal/frontend/fastload.go',
        './internal/incremental',
        'TestFastPathAndBudgetAndIndexRecoveryRegressions',
        'DisableUnusedImportCheck: false,',
        'DisableUnusedImportCheck: true,',
        'AUD-01 FAILURE',
    ),
    (
        'M12',
        'internal/report/report.go',
        './internal/report',
        'TestSafeRelativeURIControlCharBypassAndDiagCapAgreement',
        'if r >= 0x20 && r != 0x7f {',
        'if true {',
        'SafeRelativeURI',
    ),
    (
        'M13',
        'internal/incremental/cache.go',
        './internal/incremental',
        'TestCacheRejectsSymlinkedLockMarkerAndSubdirs',
        'func openLockFileSafe(lockPath string) (*os.File, error) {\n\tif info, err := os.Lstat(lockPath); err == nil {\n\t\tif info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {\n\t\t\treturn nil, fmt.Errorf("%w: LOCK is symlink or non-regular file", ErrCachePathUnsafe)\n\t\t}\n\t} else if !os.IsNotExist(err) {\n\t\treturn nil, err\n\t}\n\tlf, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)',
        'func openLockFileSafe(lockPath string) (*os.File, error) {\n\tlf, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0600)',
        'NEW-02 FAILURE',
    ),
]


def main():
    source = Path.cwd()
    out = source / '.work/mutation'
    out.mkdir(parents=True, exist_ok=True)
    results = []
    with tempfile.TemporaryDirectory(prefix='copy-', dir=out) as name:
        target = Path(name)
        for path in ['go.mod', 'go.sum', 'internal']:
            p = source / path
            if not p.exists():
                continue
            q = target / path
            q.parent.mkdir(parents=True, exist_ok=True)
            if p.is_dir():
                shutil.copytree(p, q)
            else:
                shutil.copy2(p, q)
        for mid, relfile, pkg, test, before, after, marker in MUTANTS:
            code = target / relfile
            original = code.read_text()
            original_hash = hashlib.sha256(code.read_bytes()).hexdigest()
            assert original.count(before) == 1, (mid, 'mutation anchor not unique in', relfile)
            records = []
            for stage, text in [('baseline', original), ('mutated', original.replace(before, after, 1)), ('restored', original)]:
                code.write_text(text)
                cmd = ['go', 'test', pkg, '-count=1', '-run', '^' + test + '$', '-v']
                p = subprocess.run(cmd, cwd=target, capture_output=True, timeout=90)
                log = p.stdout + p.stderr
                path = out / (mid + '-' + stage + '.log')
                path.write_bytes(log[:1048576])
                assert len(log) <= 1048576, 'log limit'
                records.append({
                    'stage': stage,
                    'argv': cmd,
                    'exit': p.returncode,
                    'log': path.name,
                    'sha256': hashlib.sha256(log).hexdigest(),
                    'source_sha256': hashlib.sha256(code.read_bytes()).hexdigest(),
                })
                if stage == 'mutated':
                    assert p.returncode != 0 and ('--- FAIL: ' + test).encode() in log and marker.encode() in log, (
                        mid,
                        'mutant did not fail expected assertion',
                        log[-2000:],
                    )
                else:
                    assert p.returncode == 0, (mid, stage, log[-2000:])
            assert hashlib.sha256(code.read_bytes()).hexdigest() == original_hash
            results.append({'id': mid, 'file': relfile, 'test': test, 'status': 'PASS', 'sequence': records})
    payload = {
        'status': 'PASS',
        'scope': 'thirteen enumerated critical mutants (5 kernel + 8 incremental/early-cutoff/fastload/policy/URI/cache-symlink security); no mutation score claim beyond enumerated mutants',
        'mutants': results,
    }
    (out / 'summary.json').write_text(json.dumps(payload, indent=2) + '\n')
    print(json.dumps({'status': 'PASS', 'killed_mutants': len(results), 'protocol': 'baseline pass -> expected assertion fail -> restored pass'}))


if __name__ == '__main__':
    main()
