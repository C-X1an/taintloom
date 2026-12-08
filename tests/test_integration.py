import json,os,subprocess,tempfile,unittest
from pathlib import Path
class CLIContract(unittest.TestCase):
    def run_graph(self,body,opts=()):
        with tempfile.TemporaryDirectory(dir='.work/tmp') as d:
            p=Path(d)/'input.json';p.write_text(body)
            return subprocess.run(['.work/bin/taintloom','analyze-ir','--input',str(p),*opts],capture_output=True,timeout=5)
    def test_complete_empty(self):
        p=self.run_graph('{"version":1,"nodes":[],"edges":[]}');self.assertEqual(p.returncode,0);r=json.loads(p.stdout);self.assertEqual(r['coverage'],'COMPLETE');self.assertEqual(r['findings'],[])
    def test_unknown_dominates_empty(self):
        p=self.run_graph('{"version":1,"nodes":[{"id":"u","kind":"unknown"}],"edges":[]}');self.assertEqual(p.returncode,3);r=json.loads(p.stdout);self.assertEqual(r['coverage'],'INCOMPLETE');self.assertEqual(r['findings'],[])
    def test_budget_not_safe(self):
        p=self.run_graph(Path('examples/flow.json').read_text(),['--max-work','1']);self.assertEqual(p.returncode,3);self.assertIn('work_budget',json.loads(p.stdout)['reasons'])
    def test_ambiguity_rejected(self):
        for body in ['{"version":1,"version":1}','{"version":1,"Version":2}','{"version":1,"extra":1}']:
            with self.subTest(body=body):p=self.run_graph(body);self.assertEqual(p.returncode,2);self.assertEqual(p.stdout,b'');self.assertIn('error',json.loads(p.stderr))
    def test_demo_findings(self):
        p=self.run_graph(Path('examples/flow.json').read_text());self.assertEqual(p.returncode,1);r=json.loads(p.stdout);self.assertEqual([f['category'] for f in r['findings']],['secret'])
if __name__=='__main__':unittest.main()
