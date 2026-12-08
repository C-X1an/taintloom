#!/usr/bin/env python3
import subprocess
from pathlib import Path
files=[str(p) for top in ['cmd','internal','tests'] for p in Path(top).rglob('*.go') if '.work' not in p.parts]
p=subprocess.run(['gofmt','-l',*files],capture_output=True,text=True,check=True)
if p.stdout.strip():print(p.stdout);raise SystemExit(1)
print('PASS gofmt')
