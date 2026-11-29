import math
C=[0.6180339887,1.2720196495,0.3819660113,2.0581710272]
def f(s):
    acc=drift=0.0
    for i,x in enumerate(s):
        c=C[i%4]; term=math.tanh(x*c)*math.cos(i*c); drift+=math.sin(x*0.5); acc+=term*(1+drift*0.01)
    acc/=len(s); r=acc
    for _ in range(3): r=r-(math.tanh(r)-acc)/(1-math.tanh(r)**2+1e-9)
    return r
