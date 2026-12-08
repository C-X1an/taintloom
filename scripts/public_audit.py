#!/usr/bin/env python3
"""Publication preflight; scanners are not proof that no secret exists."""
import argparse,json,re,subprocess
from pathlib import Path
ALLOWED_DIRS={'cmd','internal','tests','examples','scripts','spec','docs','.github','evals','benchmarks'}
ALLOWED_ROOT={'README.md','AGENTS.md','PRD.md','ARCHITECTURE.md','API_SPEC.md','ACCEPTANCE_SPEC.md','SECURITY.md','THREAT_MODEL.md','EVALUATION.md','BENCHMARKS.md','OPERATIONS.md','DEPENDENCIES.md','DECISIONS.md','CONTRIBUTING.md','VERIFICATION.md','VERIFICATION_REPORT.md','CLAIMS_EVIDENCE.md','LIMITATIONS.md','LICENSE','NOTICE','Makefile','go.mod','go.sum','.go-version','.gitignore','.gitattributes','PUBLICATION.md'}
BAD_NAMES={'private','research','node_modules','.env','credentials.json','Base Resume.docx','Project Research Prompt.txt','CODEX_MASTER_PROMPT.md','portfolio_profile.yaml'}
secret_patterns=[r'-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----',r'gh[pousr]_[A-Za-z0-9]{30,}',r'github_pat_[A-Za-z0-9_]{40,}',r'AKIA[0-9A-Z]{16}',r'sk-proj-[A-Za-z0-9_-]{30,}']
root=Path(__file__).resolve().parents[1];errors=[];count=0
for p in root.rglob('*'):
    rel=p.relative_to(root)
    if any(x in {'.git','.work','__pycache__'} for x in rel.parts):continue
    if p.is_symlink():errors.append(str(rel)+': symlink');continue
    if not p.is_file():continue
    count+=1
    if any(x in BAD_NAMES for x in rel.parts):errors.append(str(rel)+': forbidden filename')
    if len(rel.parts)==1 and rel.name not in ALLOWED_ROOT:errors.append(str(rel)+': root not allowlisted')
    if len(rel.parts)>1 and rel.parts[0] not in ALLOWED_DIRS:errors.append(str(rel)+': directory not allowlisted')
    if p.stat().st_size>5_000_000:errors.append(str(rel)+': oversized public file')
    try:s=p.read_text()
    except UnicodeError:errors.append(str(rel)+': binary requires explicit review');continue
    for pattern in secret_patterns:
        if re.search(pattern,s):errors.append(str(rel)+': likely credential')
# A tracked ignored file is still publishable: inspect the index when available.
p=subprocess.run(['git','ls-files','-z'],cwd=root,capture_output=True)
if p.returncode==0:
    for name in p.stdout.decode().split('\0'):
        if name and any(part in {'.work','private','__pycache__'} or part in BAD_NAMES for part in Path(name).parts):errors.append(name+': forbidden tracked file')
print(json.dumps({'status':'PASS' if not errors else 'FAIL','public_files_checked':count,'errors':errors,'limitations':['regex scan is incomplete','prior Git history and binary assets require separate review','private handoff must never be published']},indent=2))
raise SystemExit(1 if errors else 0)
