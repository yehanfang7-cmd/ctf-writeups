import math
_A = (0.6180339887, 1.2720196495, 0.3819660113, 2.0581710272)
def f(series):
    n = len(series)
    acc = 0.0
    S = 0.0
    for k, x in enumerate(series):
        a = _A[k % 4]
        S += math.sin(0.5 * x)
        acc += math.cos(k * a) * math.tanh(a * x) * (1.0 + 0.01 * S)
    if n == 0:
        return float('nan')
    z = acc / n
    if z >= 1.0:
        return float('inf') if z == 1.0 else float('nan')
    if z <= -1.0:
        return float('-inf') if z == -1.0 else float('nan')
    return math.atanh(z)
