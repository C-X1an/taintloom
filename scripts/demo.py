#!/usr/bin/env python3
import html,json,subprocess
from pathlib import Path
p=subprocess.run(['.work/bin/taintloom','analyze-ir','--input','examples/flow.json'],capture_output=True,timeout=10)
assert p.returncode==1,p.stderr
r=json.loads(p.stdout)
assert r['coverage']=='COMPLETE' and len(r['findings'])==1 and r['findings'][0]['category']=='secret'
work=Path('.work');work.mkdir(exist_ok=True)
text='<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'; base-uri \'none\'; form-action \'none\'"><title>TaintLoom IR kernel demonstration</title><body><main><h1>TaintLoom</h1><h2>IR kernel demonstration</h2><p>Real offline execution of an explicit JSON IR graph (<code>analyze-ir</code>). For full Go source analysis and incremental caching, run <code>make demo-source</code>.</p><h2>Analysis coverage: '+html.escape(r['coverage'])+'</h2><p>Complete only for the supplied graph/model, not a vulnerability-free claim.</p><h2>Finding</h2><p>The modeled wrapper removes untrusted input taint, but not secret disclosure taint.</p><ol>'
for node in r['findings'][0]['path']:text+='<li>'+html.escape(node)+'</li>'
text+='</ol><h2>Machine result</h2><pre>'+html.escape(json.dumps(r,indent=2))+'</pre></main></body></html>'
(work/'demo.html').write_text(text);(work/'demo-result.json').write_text(json.dumps(r,indent=2)+'\n')
print('PASS real IR demo; .work/demo.html and .work/demo-result.json')
