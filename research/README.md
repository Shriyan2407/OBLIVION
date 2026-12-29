# OBLIVION research

Papers, figures and scripts about OBLIVION as a **post-quantum** scheme for private
aggregation. Everything here describes the library at commit `d364848` and does not
change it.

## Documents

| File | What it is |
|---|---|
| [`papers/oblivion-post-quantum-paper.pdf`](papers/oblivion-post-quantum-paper.pdf) ([.docx](papers/oblivion-post-quantum-paper.docx)) | Research paper, 16 pages: *OBLIVION: Post-Quantum Private Aggregation with a From-Scratch Ring-LWE Homomorphic Encryption Scheme*. 8 figures, 7 tables, 39 references. |
| [`papers/oblivion-post-quantum-paper-10-pages.pdf`](papers/oblivion-post-quantum-paper-10-pages.pdf) ([.docx](papers/oblivion-post-quantum-paper-10-pages.docx)) | The same paper fitted to 10 pages, with no result, figure or citation removed. |
| [`papers/oblivion-mathematics.pdf`](papers/oblivion-mathematics.pdf) ([.docx](papers/oblivion-mathematics.docx)) | *The Mathematics of OBLIVION*, 17 pages: every equation behind the scheme, from modular arithmetic to lattice attacks and Shor's algorithm, with proofs, worked toy examples and 17 figures. |
| [`guide/oblivion-explained-simply.html`](guide/oblivion-explained-simply.html) | A plain-language guide for non-specialists (open it in a browser). |
| [`oblivion_all_in_one.py`](oblivion_all_in_one.py) | The whole library and a demo in one file (Python 3.9+, no packages): `python research/oblivion_all_in_one.py`. |

Figures are in [`figures/paper/`](figures/paper) and [`figures/math/`](figures/math).

## Main results

- **As released** (`n = 256`, 51-bit `q`): two multiplications in a row decrypt
  correctly, the third fails. The cheapest known attack costs at most about 2^41
  operations, so this profile is for learning only.
- **OBLIVION-PQ** (`n = 4096`, 100-bit prime `q`, `t = 256`, error σ ≈ 3.24): the
  same scheme code supports four multiplications in a row. The lattice estimator
  (commit `6876cd0`) puts the cheapest attack at 2^137 classical (MATZOV) and 2^130
  quantum (sieving); under the stricter core-SVP model it is 2^108 / 2^98, so
  `n = 8192` is advised where 128 core-SVP bits are required.
- Measured noise matches theory: fresh noise 2^5.98 / 2^10.15 against predicted
  2^6.03 / 2^9.99; 15.0 / 18.8 bits of growth per multiplication against heuristic
  bounds of 19 / 23.

## Reproducing the numbers

| Script | Needs | Reproduces |
|---|---|---|
| [`scripts/pq_profile.py`](scripts/pq_profile.py) | Python only (~2 min) | OBLIVION-PQ timings, noise per depth, sizes and the aggregation demo |
| [`scripts/pq_estimates.py`](scripts/pq_estimates.py) | SageMath + [lattice estimator](https://github.com/malb/lattice-estimator) `6876cd0` | Attack-cost estimates for both profiles |
| [`scripts/mlkem_estimates.py`](scripts/mlkem_estimates.py) | same | ML-KEM-768 reference row |
| [`scripts/primal_attack.py`](scripts/primal_attack.py) | `fpylll` | LLL/BKZ key recovery on small instances |

```bash
python research/scripts/pq_profile.py pq_profile.json
LATTICE_ESTIMATOR=path/to/lattice-estimator sage -python research/scripts/pq_estimates.py estimates.json
```

`pq_profile.py` swaps in NTT versions of two arithmetic routines at run time (checked
equal to the library's schoolbook versions first); the library itself is unchanged.
