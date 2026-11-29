import math

# Recovered black-box function.
# f(x) = atanh( (1/n) * sum_t cos(t*B_t) * tanh(B_t*x_t) * (1 + 0.01*sum_{k<=t} sin(x_k/2)) )
# B_t cycles with period 4 through golden-ratio powers given as 10-decimal literals:
# phi^-1, phi^0.5, phi^-2, phi^1.5
_B = (0.6180339887, 1.2720196495, 0.3819660113, 2.0581710272)


def f(series):
    n = len(series)
    if n == 0:
        return 0.0
    s = 0.0
    acc = 0.0
    for t, x in enumerate(series):
        b = _B[t % 4]
        acc += math.sin(0.5 * x)
        s += math.cos(t * b) * math.tanh(b * x) * (1.0 + 0.01 * acc)
    m = s / n
    if m >= 1.0:
        m = 1.0 - 1e-16
    elif m <= -1.0:
        m = -1.0 + 1e-16
    return math.atanh(m)
