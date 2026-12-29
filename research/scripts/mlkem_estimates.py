"""Reference point: ML-KEM-768's lattice under the same classical and quantum cost models.

ML-KEM-768 = module rank 3 over Z_3329[X]/(X^256+1): LWE dimension 768, q = 3329,
secret and error centred binomial with eta = 2 (FIPS 203), m = 768 public samples.
Usage: sage -python mlkem_estimates.py <out.json>
Needs SageMath and the lattice estimator (https://github.com/malb/lattice-estimator, commit 6876cd0);
set LATTICE_ESTIMATOR to its folder (default: ./lattice-estimator).
"""
import os, sys, json
sys.path.insert(0, os.environ.get("LATTICE_ESTIMATOR", "lattice-estimator"))
from estimator import LWE, ND, RC
from estimator.reduction import ADPS16
from sage.all import log

P = LWE.Parameters(n=768, q=3329, Xs=ND.CenteredBinomial(2), Xe=ND.CenteredBinomial(2), m=768, tag="ML-KEM-768")
MODELS = {
    "MATZOV (classical, default)": RC.MATZOV,
    "core-SVP classical (0.292 beta)": ADPS16("classical"),
    "core-SVP quantum (0.265 beta)": ADPS16("quantum"),
    "quantum sieving, LaaMosPol14": RC.LaaMosPol14,
}
out = {}
for mname, model in MODELS.items():
    res = LWE.estimate(P, red_cost_model=model, deny_list=("arora-gb", "bkw"), jobs=4, quiet=True)
    row = {a: round(float(log(c["rop"], 2)), 1) for a, c in res.items() if c["rop"] != float("inf")}
    best = min(row.items(), key=lambda kv: kv[1])
    out[mname] = {"attacks": row, "best": best}
    print(f"{mname}: best {best[0]} 2^{best[1]}  all {row}", flush=True)
json.dump(out, open(sys.argv[1], "w"), indent=1)
print("saved", sys.argv[1])
