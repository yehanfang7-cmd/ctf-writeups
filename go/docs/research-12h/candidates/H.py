import math

# Recovered (approximate) structure of the black-box function:
#   t_i = tanh(K[i mod 4] * x_i)
#   w_i = cos(W[i mod 4] * i + PH[i mod 4])
#   f   = atanh( AMP * (1/n) * sum_i w_i * t_i )
# Unexplained residual structure (weak cross-position coupling) ~1e-3.
K  = [0.6154910400390624, 1.2649794677734363, 0.37406435546874983, 2.072168896484378]
W  = [0.6178823852539063, 1.2718022705078122, 0.38187998046875, 2.058368334960938]
PH = [0.005393432617187501, 0.004062988281249999, -0.007468994140624997, -0.0050191650390625]
AMP = 0.9972041015625

def f(series):
    xs = [float(v) for v in series]
    n = len(xs)
    if n == 0:
        return 0.0
    s = 0.0
    for i, x in enumerate(xs):
        r = i % 4
        s += math.cos(W[r] * i + PH[r]) * math.tanh(K[r] * x)
    z = AMP * s / n
    if z >= 1.0:
        z = 1.0 - 1e-16
    elif z <= -1.0:
        z = -1.0 + 1e-16
    return math.atanh(z)
