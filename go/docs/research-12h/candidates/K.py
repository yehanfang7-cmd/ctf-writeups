import math
PHI=(1+math.sqrt(5))/2
KS=[PHI-1, math.sqrt(PHI), 2-PHI, PHI*math.sqrt(PHI)]
def _inner(x, A=0.01, half=0.5, ks=KS):
    n=len(x); g=0.0; s=0.0
    for i,v in enumerate(x):
        k=ks[i%4]
        s+=math.sin(v*half)
        g+=math.cos(i*k)*math.tanh(k*v)*(1+A*s)
    return g/n
def _out(G, eps=1e-9, N=3):
    y=G
    for _ in range(N):
        t=math.tanh(y)
        y=y-(t-G)/((1-t*t)+eps)
    return y
def f(series):
    x=[float(v) for v in series]
    if not x: return 0.0
    return _out(_inner(x))
