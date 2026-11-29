import math
# w_k = golden-ratio powers truncated to 10 decimals, period 4 in position k
W = [0.6180339887, 1.2720196495, 0.3819660113, 2.0581710272]
EPS = 0.01

def f(series):
    n = len(series)
    if n == 0:
        return 0.0
    S = 0.0
    tot = 0.0
    for k, x in enumerate(series):
        x = float(x)
        w = W[k % 4]
        S += math.sin(x / 2)
        tot += math.cos(k * w) * math.tanh(w * x) * (1 + EPS * S)
    m = tot / n
    if m >= 1.0:
        return float('inf')
    if m <= -1.0:
        return float('-inf')
    return math.atanh(m)
