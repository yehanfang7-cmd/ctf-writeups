import math

_B = (0.6180339887, 1.2720196495, 0.3819660113, 2.0581710272)


def f(series):
    n = len(series)
    c = 0.0
    acc = 0.0
    for k, x in enumerate(series):
        x = float(x)
        b = _B[k % 4]
        c += math.sin(x / 2.0)
        acc += math.cos(k * b) * math.tanh(b * x) * (1.0 + 0.01 * c)
    z = acc / n
    # 3 Newton steps for atanh(z) starting at y=z, derivative regularised by +1e-9
    y = z
    for _ in range(3):
        t = math.tanh(y)
        y = y - (t - z) / (1.0 - t * t + 1e-9)
    return y
