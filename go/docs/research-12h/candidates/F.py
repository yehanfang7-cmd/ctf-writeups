import math

_PHI = (1.0 + math.sqrt(5.0)) / 2.0
# per-position frequency, cycles with i mod 4
_A = (1.0 / _PHI, math.sqrt(_PHI), 1.0 / (_PHI * _PHI), _PHI ** 1.5)


def f(series):
    n = len(series)
    if n == 0:
        return 0.0
    s = 0.0
    for i, v in enumerate(series):
        a = _A[i % 4]
        s += math.cos(a * i) * math.tanh(a * v)
    return s / n
