import math

_A = (0.6180339887, 1.2720196495, 0.3819660113, 2.0581710272)


def f(series) -> float:
    n = len(series)
    if n == 0:
        return 0.0
    m = 0.0
    s = 0.0
    for i, v in enumerate(series):
        v = float(v)
        a = _A[i % 4]
        m += math.sin(v * 0.5)
        s += math.cos(i * a) * math.tanh(a * v) * (1.0 + 0.01 * m)
    y = s / n
    if y >= 1.0:
        y = 1.0 - 1e-16
    elif y <= -1.0:
        y = -1.0 + 1e-16
    return math.atanh(y)
