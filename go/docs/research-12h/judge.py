# usage: python -I judge.py candidate.py   (candidate defines f(series)->float)
import sys, json, math, importlib.util
spec=importlib.util.spec_from_file_location("cand", sys.argv[1]); m=importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
import os; d=os.path.dirname(os.path.abspath(__file__))
rows=[json.loads(l) for l in open(d+'/hidden.jsonl')]
truth=[float(l) for l in open(os.path.join(d, os.environ.get('TRUTH','truth.txt')))]
errs=[]
for r,t in zip(rows,truth):
    try: v=float(m.f(r))
    except Exception as e: v=float('nan')
    errs.append(abs(v-t) if not math.isnan(v) else float('inf'))
n=len(errs)
for tol in (1e-12,1e-9,1e-6,1e-3):
    print(f"within {tol:g}: {sum(e<=tol for e in errs)}/{n}")
print("max err:", max(errs))
