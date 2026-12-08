#!/usr/bin/env python3
"""Clean public-only copy reproduction with fresh build cache & verified offline modules (AC-021)."""
from __future__ import annotations
import os, shutil, stat, subprocess, tempfile
from pathlib import Path


def force_rmtree(path: Path) -> None:
    if not path.exists():
        return
    for base, dirs, files in os.walk(path, topdown=False):
        for name in files:
            p = Path(base) / name
            try:
                os.chmod(p, stat.S_IRUSR | stat.S_IWUSR)
            except OSError:
                pass
        for name in dirs:
            p = Path(base) / name
            try:
                os.chmod(p, stat.S_IRWXU)
            except OSError:
                pass
    try:
        os.chmod(path, stat.S_IRWXU)
    except OSError:
        pass
    shutil.rmtree(path, ignore_errors=True)


def main() -> int:
    root = Path.cwd()
    work = root / '.work/clean'
    work.mkdir(parents=True, exist_ok=True)

    # Locate pre-resolved verified Go module download cache for strict offline checksum verification.
    src_mod_cache = Path(os.environ.get('GOMODCACHE', str(root / '.work/cache/go-mod')))
    download_cache = src_mod_cache / 'cache/download'

    tmp_path = Path(tempfile.mkdtemp(prefix='checkout-', dir=work))
    try:
        target = tmp_path / 'source'
        shutil.copytree(root, target, ignore=shutil.ignore_patterns('.git', '.work', '__pycache__', '*.pyc'))

        fresh_gocache = tmp_path / 'gocache'
        fresh_gomodcache = tmp_path / 'gomodcache'
        fresh_tmp = tmp_path / 'tmp'
        fresh_gocache.mkdir()
        fresh_gomodcache.mkdir()
        fresh_tmp.mkdir()

        env = dict(os.environ)
        env.update(
            GOCACHE=str(fresh_gocache),
            GOMODCACHE=str(fresh_gomodcache),
            TMPDIR=str(fresh_tmp),
            GOTOOLCHAIN='local',
            GOSUMDB='off',
        )
        if download_cache.is_dir():
            local_proxy = tmp_path / 'modproxy'
            shutil.copytree(download_cache, local_proxy)
            env['GOPROXY'] = 'file://' + str(local_proxy.resolve())
        else:
            env['GOPROXY'] = 'off'

        mopts = [
            f'GOCACHE={fresh_gocache}',
            f'GOMODCACHE={fresh_gomodcache}',
            f'TMPDIR={fresh_tmp}',
            f'GOPROXY={env["GOPROXY"]}',
        ]
        cmds = [
            ['make', *mopts, 'toolchain-check'],
            ['make', *mopts, 'bootstrap'],
            ['make', *mopts, 'build', 'fmt-check', 'lint', 'typecheck', 'unit', 'integration', 'acceptance-full', 'security-local', 'demo', 'demo-source'],
        ]
        for cmd in cmds:
            p = subprocess.run(cmd, cwd=target, env=env, timeout=300)
            if p.returncode:
                return p.returncode
        print('PASS fresh public-only copy, empty Go build cache, offline go.sum verification, and full v1 gates')
        return 0
    finally:
        force_rmtree(tmp_path)


if __name__ == '__main__':
    raise SystemExit(main())
