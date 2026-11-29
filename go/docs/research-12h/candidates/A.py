import math

# per-residue-class (j mod 4) constants
_A = (0.6180339887, 1.2720196495, 0.3819660113, 2.0581710272)        # tanh gains
_TH = (0.6180339887, 0.2987766772948965, 0.3819660113, 0.4873747004051031)  # position freqs


def f(series):
    n = len(series)
    S = 0.0
    tot = 0.0
    for j, x in enumerate(series):
        x = float(x)
        S += math.sin(0.5 * x)          # running sum of sin(x/2)
        r = j & 3
        tr = math.cos(_TH[r] * j) if r % 2 == 0 else math.sin(_TH[r] * j)
        tot += tr * math.tanh(_A[r] * x) * (1.0 + 0.01 * S)
    B = tot / n
    # "atanh" via 3 Newton steps on tanh(y)=B starting at y=B, eps-guarded
    y = B
    for _ in range(3):
        t = math.tanh(y)
        y = y - (t - B) / (1.0 - t * t + 1e-9)
    return y
