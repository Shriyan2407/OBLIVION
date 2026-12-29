"""Classical and quantum lattice-attack estimates for OBLIVION's current and post-quantum parameter sets.

Usage: sage -python pq_estimates.py <out.json>
Needs SageMath and the lattice estimator (https://github.com/malb/lattice-estimator, commit 6876cd0);
set LATTICE_ESTIMATOR to its folder (default: ./lattice-estimator).
"""
import os, sys, json
sys.path.insert(0, os.environ.get("LATTICE_ESTIMATOR", "lattice-estimator"))
from estimator import LWE, ND, RC
from estimator.reduction import ADPS16
from sage.all import oo, log

def log2(x):
    try:
        return float(log(x, 2))
    except Exception:
        return None

Q_PQ = 1267650600228229401496702836737   # 100-bit prime, q = 1 mod 8192 (printed by the measurement run)
Q_NOW = 2**50 + 1537

SETS = {
    "OBLIVION now (n=256, 51-bit q, sigma=1)": dict(n=256, q=Q_NOW, Xe=ND.CenteredBinomial(2)),
    "OBLIVION-PQ (n=4096, 100-bit q, sigma=3.24)": dict(n=4096, q=Q_PQ, Xe=ND.CenteredBinomial(21)),
}
MODELS = {
    "MATZOV (classical, default)": RC.MATZOV,
    "core-SVP classical (0.292 beta)": ADPS16("classical"),
    "core-SVP quantum (0.265 beta)": ADPS16("quantum"),
    "quantum sieving, LaaMosPol14": RC.LaaMosPol14,
}
DENY = ("arora-gb", "bkw")

out = {}
for sname, s in SETS.items():
    P = LWE.Parameters(n=s["n"], q=s["q"], Xs=ND.UniformMod(3), Xe=s["Xe"], m=oo, tag=sname)
    out[sname] = {"log2_q": log2(s["q"]), "stddev_e": float(s["Xe"].stddev)}
    for mname, model in MODELS.items():
        print(f"\n=== {sname} | {mname} ===", flush=True)
        res = LWE.estimate(P, red_cost_model=model, deny_list=DENY, jobs=4, quiet=True)
        row = {}
        for attack, cost in res.items():
            r = log2(cost["rop"])
            if r is None or r == float("inf"):
                continue
            row[attack] = {"log2_rop": round(r, 1), "beta": int(cost.get("beta", 0)) if "beta" in cost else None}
            print(f"  {attack:12s} rop 2^{r:.1f}  beta={row[attack]['beta']}", flush=True)
        best = min(row.items(), key=lambda kv: kv[1]["log2_rop"])
        row["_best"] = {"attack": best[0], **best[1]}
        print(f"  BEST: {best[0]} 2^{best[1]['log2_rop']}", flush=True)
        out[sname][mname] = row

json.dump(out, open(sys.argv[1], "w"), indent=1)
print("saved", sys.argv[1])
