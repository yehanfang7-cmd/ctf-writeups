import math

_PHI = (1.0 + math.sqrt(5.0)) / 2.0
_A = [_PHI ** -1, _PHI ** 0.5, _PHI ** -2, _PHI ** 1.5]


def f(series):
    x = [float(v) for v in series]
    n = len(x)
    if n == 0:
        return 0.0
    S = 0.0
    C = 0.0
    for j, v in enumerate(x):
        a = _A[j % 4]
        C += math.sin(0.5 * v)
        S += math.cos(j * a) * math.tanh(a * v) * (1.0 + 0.01 * C)
    S /= n
    lim = 1.0 - 1e-15
    if S > lim:
        S = lim
    elif S < -lim:
        S = -lim
    return math.atanh(S)
