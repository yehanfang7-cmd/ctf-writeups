import math
# Partial recovery only: license was blocked after ~24 successful queries.
# Constant series c*[1]*n are fit by a*tanh(b*c+d)-a*tanh(d) (max err ~4e-3 on probes);
# non-constant series use a shrunk version of that curve on the mean (weak baseline).
_A, _B, _D = 0.2859153101045483, 1.3618593856865815, -0.02163926609912754
def _g(c):
    return _A * math.tanh(_B * c + _D) - _A * math.tanh(_D)
def f(series):
    n = len(series)
    if n == 0:
        return 0.0
    m = sum(series) / n
    if all(x == series[0] for x in series):
        return _g(m)
    return 0.5 * _g(m)
