"""Primal (uSVP / Kannan-embedding) lattice attack on a Ring-LWE instance with OBLIVION's released modulus.

Builds a random instance b = a*s + e (q = 2^50 + 1537, ternary s, centred binomial e with eta = 2),
embeds m of its equations in a lattice of dimension n + m + 1, runs LLL and then BKZ with growing
block sizes, and reports whether the exact secret was recovered.

Usage: python primal_attack.py <m> <n>     e.g.  python primal_attack.py 128 128
Needs fpylll. The research papers report that LLL recovered the exact key of a half-size instance
(n = 128) in 362.5 s on one core, while n = 256 did not finish within about 25 CPU-minutes.
Timings depend on the machine, m and the fpylll version.
"""
import random, time, sys
from fpylll import IntegerMatrix, LLL, BKZ, GSO
from fpylll.algorithms.bkz2 import BKZReduction
from fpylll import BKZ as BKZparam
n = int(sys.argv[2]); q = 2**50 + 1537; m = int(sys.argv[1])
rng = random.SystemRandom()
def cbd2(): return sum(rng.getrandbits(1) for _ in range(2)) - sum(rng.getrandbits(1) for _ in range(2))
a = [rng.randrange(q) for _ in range(n)]
s = [rng.choice([-1, 0, 1]) for _ in range(n)]
e = [cbd2() for _ in range(n)]
# negacyclic product b = a*s + e in Z_q[x]/(x^n+1)
b = [0]*n
for i in range(n):
    if a[i] == 0: continue
    for j in range(n):
        if s[j] == 0: continue
        k = i + j
        if k < n: b[k] += a[i]*s[j]
        else: b[k-n] -= a[i]*s[j]
b = [(b[k] + e[k]) % q for k in range(n)]
# row k of the LWE matrix: coefficient k of a*s as linear form in s
def row(k):
    r = [0]*n
    for j in range(n):
        i = k - j
        r[j] = a[i] if i >= 0 else (-a[i+n]) % q
    return r
A = [row(k) for k in range(m)]
d = n + m + 1
B = IntegerMatrix(d, d)
# rows 0..m-1: q*e_k on error coords; rows m..m+n-1: secret rows; last: embedding
# coordinate order: (e part [m], s part [n], 1)
for k in range(m): B[k, k] = q
for i in range(n):
    B[m+i, m+i] = 1
    for k in range(m): B[m+i, k] = (-A[k][i]) % q
for k in range(m): B[d-1, k] = b[k]
B[d-1, d-1] = 1
target = e[:m] + s + [1]
def found(B):
    for r in range(min(d, 5)):
        v = [B[r, c] for c in range(d)]
        if v == target or [-x for x in v] == target: return True
    return False
print(f"n={n} m={m} d={d} log2q~50 |target|^2={sum(x*x for x in target)}", flush=True)
t0 = time.time()
LLL.reduction(B, delta=0.99)
print(f"LLL done {time.time()-t0:.1f}s found={found(B)}", flush=True)
if not found(B):
    for beta in [10, 15, 20, 25, 30, 35, 40]:
        par = BKZparam.Param(block_size=beta, strategies=BKZparam.DEFAULT_STRATEGY, max_loops=4, flags=BKZparam.AUTO_ABORT|BKZparam.MAX_LOOPS)
        BKZ.reduction(B, par)
        ok = found(B)
        print(f"BKZ-{beta} cumulative {time.time()-t0:.1f}s found={ok}", flush=True)
        if ok: break
print("secret recovered:", found(B), "total seconds", round(time.time()-t0,1))
