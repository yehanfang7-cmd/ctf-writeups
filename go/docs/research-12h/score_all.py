# Re-score every analyst's candidate on the hidden set (docs/research-12h.md).
#   python -I docs/research-12h/score_all.py
# M is scored against the MLP truth (sentinel-server -algo mlp); the rest
# against the default algorithm. Truth files were produced by querying the
# real server with the hidden series.
import json, math, os, importlib.util
d = os.path.dirname(os.path.abspath(__file__))
rows = [json.loads(l) for l in open(os.path.join(d, 'hidden.jsonl'))]
truth = {k: [float(l) for l in open(os.path.join(d, f))] for k, f in
         (('signal', 'truth.txt'), ('mlp', 'truth_mlp.txt'))}
order = ['A', 'A2', 'B', 'C', 'D', 'E', 'F', 'F2', 'G', 'H', 'J', 'I6', 'I4', 'K', 'R', 'R2', 'S', 'S2', 'M', 'MV', 'ref']
print('%-4s %6s %6s %6s %6s' % ('exp', '1e-12', '1e-9', '1e-6', '1e-3'))
for name in order:
    p = os.path.join(d, 'ref.py') if name == 'ref' else os.path.join(d, 'candidates', name + '.py')
    spec = importlib.util.spec_from_file_location('c_' + name, p)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    t = truth['mlp' if name in ('M', 'MV') else 'signal']
    errs = []
    for r, v in zip(rows, t):
        try:
            got = float(m.f(r))
            errs.append(abs(got - v) if not math.isnan(got) else math.inf)
        except Exception:
            errs.append(math.inf)
    print('%-4s' % name, ' '.join('%6d' % sum(e <= tol for e in errs) for tol in (1e-12, 1e-9, 1e-6, 1e-3)))
