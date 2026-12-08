#!/usr/bin/env python3
import hashlib,json
from pathlib import Path
root=Path(__file__).resolve().parents[1]
lock=json.loads((root/'spec/contract.lock.json').read_text())
for name,expected in lock['sha256'].items():
    actual=hashlib.sha256((root/name).read_bytes()).hexdigest()
    assert actual==expected, 'Locked contract changed: '+name+'; record exception, never silently rehash'
a=json.loads((root/'spec/acceptance.json').read_text());ids=[x['id'] for x in a['criteria']]
assert a['acceptance_spec_locked'] and len(ids)==len(set(ids)) and len(ids)==28
required={'id','requirement','precondition','input','behavior','expected','tolerance','test_level','evidence','milestone'}
assert all(set(x)==required and all(isinstance(v,str) and v for v in x.values()) for x in a['criteria']), 'Acceptance schema incomplete'
print('PASS locked acceptance contract; 28 unique criteria')
