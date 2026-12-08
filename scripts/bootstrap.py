#!/usr/bin/env python3
import subprocess,sys
from pathlib import Path
assert sys.version_info>=(3,11),'Python >=3.11 required'
for name in ['bin','cache/go-build','cache/go-mod','tmp','evidence']:Path('.work',name).mkdir(parents=True,exist_ok=True)
p=subprocess.run(['go','version'],capture_output=True,text=True,check=True)
print(p.stdout.strip());print('Release target: go'+Path('.go-version').read_text().strip())
print('No tools downloaded; no services started. Use make targets for bounded local paths.')
