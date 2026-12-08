#!/usr/bin/env python3
"""Independent Floyd-Warshall oracle, not the production BFS algorithm."""
from __future__ import annotations
import argparse, itertools, json, random, subprocess, time
from pathlib import Path

def expected(g):
    nodes=g['nodes']; ids=[n['id'] for n in nodes]; pos={v:i for i,v in enumerate(ids)}; found={}; n=len(ids)
    for source in nodes:
        if source['kind']!='source':continue
        for cat in source['labels']:
            blocked={p['id'] for p in nodes if p['kind']=='sanitize' and cat in p['cleans']}
            distance=[[10**9]*n for _ in range(n)]
            for i,v in enumerate(ids):
                if v not in blocked: distance[i][i]=0
            for e in g['edges']:
                if e['from'] not in blocked and e['to'] not in blocked: distance[pos[e['from']]][pos[e['to']]]=1
            for k in range(n):
                for i in range(n):
                    for j in range(n): distance[i][j]=min(distance[i][j],distance[i][k]+distance[k][j])
            for sink in nodes:
                if sink['kind']=='sink' and (not sink.get('accepts') or cat in sink['accepts']):
                    d=distance[pos[source['id']]][pos[sink['id']]]
                    if d<10**9:found[(source['id'],cat,sink['id'])]=d
    return found

def check(binary,g,path):
    path.write_text(json.dumps(g)); p=subprocess.run([binary,'analyze-ir','--input',str(path)],capture_output=True,timeout=5)
    assert p.returncode in (0,1,3), (p.returncode,p.stderr[:1000])
    actual=json.loads(p.stdout); want=expected(g); got={(f['source'],f['category'],f['sink']):f for f in actual['findings']}
    assert set(got)==set(want),{'graph':g,'actual':actual,'expected':list(want)}
    assert len(got)==len(actual['findings']),'duplicate findings'
    incomplete=any(n['kind']=='unknown' for n in g['nodes'])
    assert actual['coverage']==('INCOMPLETE' if incomplete else 'COMPLETE')
    assert p.returncode==(3 if incomplete else (1 if want else 0))
    edges={(e['from'],e['to']) for e in g['edges']}; nodes={n['id']:n for n in g['nodes']}
    for key,f in got.items():
        assert f['path'][0]==f['source'] and f['path'][-1]==f['sink']
        assert len(f['path'])-1==want[key], 'non-shortest witness'
        assert all((a,b) in edges for a,b in zip(f['path'],f['path'][1:])), 'non-edge witness'
        assert all(not(nodes[v]['kind']=='sanitize' and f['category'] in nodes[v]['cleans']) for v in f['path'])
    return actual

def main():
    ap=argparse.ArgumentParser(); ap.add_argument('--binary',default='.work/bin/taintloom');ap.add_argument('--random-cases',type=int,default=1000);a=ap.parse_args()
    work=Path('.work/oracle');work.mkdir(parents=True,exist_ok=True);path=work/'graph.json';start=time.monotonic();count=0
    nodes=[{'id':'s','kind':'source','labels':['x','y']},{'id':'a','kind':'flow'},{'id':'b','kind':'sanitize','cleans':['x']},{'id':'t','kind':'sink'}]
    pairs=list(itertools.permutations([n['id'] for n in nodes],2))
    for mask in range(1<<len(pairs)):
        edges=[dict(zip(('from','to'),e)) for bit,e in enumerate(pairs) if mask>>bit&1]
        check(a.binary,{'version':1,'nodes':nodes,'edges':edges},path);count+=1
    rng=random.Random(20261208)
    for _ in range(a.random_cases):
        ns=[{'id':'s','kind':'source','labels':['x','y']},{'id':'s2','kind':'source','labels':['y']},{'id':'t','kind':'sink','accepts':['x']},{'id':'t2','kind':'sink'}]
        for i in range(rng.randint(1,8)):
            kind=rng.choice(['flow','flow','sanitize','unknown']);node={'id':'n'+str(i),'kind':kind}
            if kind=='sanitize':node['cleans']=[rng.choice(['x','y'])]
            ns.append(node)
        es=[{'from':x['id'],'to':y['id']} for x in ns for y in ns if rng.random()<.14]
        g={'version':1,'nodes':ns,'edges':es};before=check(a.binary,g,path)
        rng.shuffle(ns);rng.shuffle(es);after=check(a.binary,g,path);assert before==after,'permutation changed result';count+=1
    summary={'status':'PASS','seed':20261208,'exhaustive_fixed_label_4node_edge_subsets':4096,'random_graphs':a.random_cases,'random_permutation_checks':a.random_cases,'total_graph_cases':count,'duration_seconds':time.monotonic()-start,'oracle':'Floyd-Warshall category-filtered distances; witness validation; not all label assignments exhaustive'}
    (work/'summary.json').write_text(json.dumps(summary,indent=2)+'\n');print(json.dumps(summary))
if __name__=='__main__':main()
