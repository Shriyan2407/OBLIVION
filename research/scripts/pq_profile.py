"""OBLIVION-PQ: run OBLIVION's unchanged BFV code at post-quantum parameters and measure it.

Profile: n = 4096, a 100-bit prime q with q = 1 (mod 2n), t = 256, centred binomial
errors with eta = 21 (sigma ~ 3.24), and the OS random number generator.

The library code is not modified. For speed, this harness swaps two arithmetic routines
at run time and checks both against the library's own schoolbook versions first:
  * ring.poly_mul -> a negacyclic NTT product modulo q;
  * rlwe._mul_int -> the same NTT modulo a 220-bit auxiliary prime, for the exact
    integer tensor product inside multiplication.
It also wraps rlwe.sample_error so that errors use eta = 21.

Usage (from the repo root; pure Python, no packages; about two minutes):
    python research/scripts/pq_profile.py [out.json]

Results reported in the research papers (29 Dec 2026, Python 3.13):
keygen 297.3 ms, relinearization key 2099.0 ms, encrypt 586.1 ms, decrypt 42.0 ms,
add 0.81 ms, multiply + relinearize 821.1 ms; four multiplications in a row decrypt
correctly and the fifth fails; ciphertext 100 KiB. Timings depend on the machine.
"""
import json
import math
import platform
import random
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "python"))
from oblivion.params import Params  # noqa: E402
from oblivion import rlwe, ring, sampling, encoding  # noqa: E402


def is_prime(n, k=40):
    if n < 2:
        return False
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n % p == 0:
            return n == p
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    r = random.Random(1)
    for _ in range(k):
        a = r.randrange(2, n - 1)
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


N = 4096
M = 2 * N


def prime_below(bits):
    """Largest prime below 2**bits that is 1 mod 2n (so the negacyclic NTT exists)."""
    k = ((1 << bits) - 1) // M
    while not is_prime(k * M + 1):
        k -= 1
    return k * M + 1


Q = prime_below(100)       # 1267650600228229401496702836737
P_BIG = prime_below(220)   # auxiliary prime for the exact integer tensor product


# ---- generic negacyclic NTT (harness only; OBLIVION's own code is unchanged) ----
def setup(p, n):
    r = random.Random(7)
    while True:
        x = r.randrange(2, p - 1)
        psi = pow(x, (p - 1) // (2 * n), p)
        if pow(psi, n, p) == p - 1:
            break
    omega = psi * psi % p
    bitrev = [int(format(i, f"0{n.bit_length() - 1}b")[::-1], 2) for i in range(n)]
    psi_inv = pow(psi, p - 2, p)
    return dict(p=p, n=n, psi_pow=[pow(psi, i, p) for i in range(n)],
                psi_inv_pow=[pow(psi_inv, i, p) for i in range(n)],
                omega=omega, omega_inv=pow(omega, p - 2, p), n_inv=pow(n, p - 2, p), bitrev=bitrev)


def ntt_cyc(a, root, T):
    p, n = T["p"], T["n"]
    a = [a[i] for i in T["bitrev"]]
    length = 2
    while length <= n:
        w_len = pow(root, n // length, p)
        half = length // 2
        ws = [1] * half
        for j in range(1, half):
            ws[j] = ws[j - 1] * w_len % p
        for start in range(0, n, length):
            for j in range(half):
                u = a[start + j]
                v = a[start + j + half] * ws[j] % p
                a[start + j] = (u + v) % p
                a[start + j + half] = (u - v) % p
        length *= 2
    return a


def negacyclic_mul(a, b, T):
    p = T["p"]
    A = ntt_cyc([x * w % p for x, w in zip(a, T["psi_pow"])], T["omega"], T)
    B = ntt_cyc([x * w % p for x, w in zip(b, T["psi_pow"])], T["omega"], T)
    c = ntt_cyc([x * y % p for x, y in zip(A, B)], T["omega_inv"], T)
    return [x * T["n_inv"] % p * w % p for x, w in zip(c, T["psi_inv_pow"])]


def main(out_path=None):
    print("q =", Q, "bits:", Q.bit_length(), "| q mod 2n =", Q % M)
    TQ, TB = setup(Q, N), setup(P_BIG, N)
    orig_poly_mul, orig_mul_int, orig_error = ring.poly_mul, rlwe._mul_int, sampling.sample_error

    def fast_poly_mul(a, b, q, n):
        assert q == Q and n == N
        return negacyclic_mul(a, b, TQ)

    def fast_mul_int(a, b, n):
        r = negacyclic_mul([x % P_BIG for x in a], [x % P_BIG for x in b], TB)
        return [x - P_BIG if x > P_BIG // 2 else x for x in r]

    # ---- check the fast multiplies equal OBLIVION's schoolbook ones ----
    chk = random.Random(3)
    a = [chk.randrange(Q) for _ in range(N)]
    b = [chk.randrange(Q) for _ in range(N)]
    t0 = time.perf_counter()
    ref = orig_poly_mul(a, b, Q, N)
    t_school = time.perf_counter() - t0
    same_q = fast_poly_mul(a, b, Q, N) == ref
    ai = [x - Q if x > Q // 2 else x for x in a]
    bi = [x - Q if x > Q // 2 else x for x in b]
    same_int = fast_mul_int(ai, bi, N) == orig_mul_int(ai, bi, N)
    t0 = time.perf_counter()
    fast_poly_mul(a, b, Q, N)
    t_fast = time.perf_counter() - t0
    print(f"fast mod-q multiply == schoolbook: {same_q}; exact tensor == schoolbook: {same_int}")
    print(f"one ring multiply at n=4096: schoolbook {t_school:.2f} s, NTT {t_fast * 1000:.1f} ms")
    if not (same_q and same_int):
        raise SystemExit("the fast multiplies disagree with the library; stopping")

    ring.poly_mul = fast_poly_mul
    rlwe._mul_int = fast_mul_int
    eta = 21  # centred binomial, sigma = sqrt(21/2) = 3.24, matching the HE Standard's sigma ~ 3.2
    rlwe.sample_error = lambda n, q, rng, eta=eta: orig_error(n, q, rng, eta)
    try:
        res = run(eta, t_school, t_fast)
    finally:
        ring.poly_mul, rlwe._mul_int, rlwe.sample_error = orig_poly_mul, orig_mul_int, orig_error
    if out_path:
        Path(out_path).write_text(json.dumps(res, indent=1))
        print("saved", out_path)


def run(eta, t_school, t_fast):
    PQ = Params(n=N, q=Q, t=256)
    D = PQ.delta
    limit = math.log2(D / 2)
    rng = random.SystemRandom()   # OS-backed cryptographic RNG
    print(f"Delta ~ 2^{math.log2(D):.2f}; decryption limit Delta/2 ~ 2^{limit:.2f}")

    def noise_log2(sk, ct, m):
        v = ring.poly_add(ct[0], ring.poly_mul(ct[1], sk.s, Q, N), Q)
        w = 0
        for i in range(N):
            e = (v[i] - D * (m[i] % 256)) % Q
            if e > Q // 2:
                e -= Q
            w = max(w, abs(e))
        return math.log2(w) if w else 0.0

    def tm(fn, reps):
        t0 = time.perf_counter()
        for _ in range(reps):
            out = fn()
        return (time.perf_counter() - t0) / reps * 1000, out

    res = {"n": N, "q": Q, "q_bits": Q.bit_length(), "t": 256, "eta": eta, "sigma": math.sqrt(eta / 2),
           "limit_log2": limit, "python": platform.python_version(),
           "ms_ring_mul_schoolbook": t_school * 1000, "ms_ring_mul_ntt": t_fast * 1000}
    ms_kg, (pk, sk) = tm(lambda: rlwe.keygen(PQ, rng), 3)
    ms_rk, rlk = tm(lambda: rlwe.gen_relin_key(PQ, sk, rng), 2)
    m1 = encoding.encode_int(123, PQ)
    m2 = encoding.encode_int(45, PQ)
    ms_enc, c1 = tm(lambda: rlwe.encrypt(PQ, pk, m1, rng), 3)
    c2 = rlwe.encrypt(PQ, pk, m2, rng)
    ms_dec, _ = tm(lambda: rlwe.decrypt(PQ, sk, c1), 3)
    ms_add, _ = tm(lambda: rlwe.add(c1, c2, PQ), 20)
    ms_mul, cm = tm(lambda: rlwe.multiply(PQ, c1, c2, rlk), 3)
    res.update(ms_keygen=ms_kg, ms_relinkey=ms_rk, ms_encrypt=ms_enc, ms_decrypt=ms_dec,
               ms_add=ms_add, ms_multiply=ms_mul, relin_digits=rlk.l,
               mul_correct=encoding.decode_int(rlwe.decrypt(PQ, sk, cm), PQ) == (123 * 45) % 256)
    print("timings (ms): keygen %.1f, relin key %.1f, encrypt %.1f, decrypt %.1f, add %.2f, multiply+relin %.1f"
          % (ms_kg, ms_rk, ms_enc, ms_dec, ms_add, ms_mul))
    print("123*45 mod 256 under encryption correct:", res["mul_correct"], "| relin digits:", rlk.l)

    # ---- noise after each multiplication, on independent key pairs ----
    trials = []
    for trial in range(3):
        pk_t, sk_t = rlwe.keygen(PQ, rng)
        rlk_t = rlwe.gen_relin_key(PQ, sk_t, rng)
        msg = encoding.encode_int(5, PQ)
        ct = rlwe.encrypt(PQ, pk_t, msg, rng)
        row = [(0, noise_log2(sk_t, ct, msg), True)]
        for d in range(1, 7):
            ct = rlwe.multiply(PQ, ct, rlwe.encrypt(PQ, pk_t, encoding.encode_int(1, PQ), rng), rlk_t)
            ok = encoding.decode_int(rlwe.decrypt(PQ, sk_t, ct), PQ) == 5
            row.append((d, noise_log2(sk_t, ct, msg), ok))
            if not ok:
                break
        trials.append(row)
        print("key pair", trial + 1, " ".join(f"d{d}:2^{b:.2f}{'' if ok else ' FAIL'}" for d, b, ok in row))
    res["trials"] = trials

    # ---- private aggregation at these parameters ----
    users = [[4, 1, 0, 2], [3, 3, 1, 0], [0, 2, 5, 1], [2, 0, 1, 4], [1, 4, 2, 2]]
    cts = [rlwe.encrypt(PQ, pk, encoding.encode_vector(u, PQ), rng) for u in users]
    acc = cts[0]
    for c in cts[1:]:
        acc = rlwe.add(acc, c, PQ)
    total = encoding.decode_vector(rlwe.decrypt(PQ, sk, acc), PQ, 4)
    res["agg_total"] = total
    res["agg_match"] = total == [sum(c) % 256 for c in zip(*users)]
    print("aggregation total:", total, "match:", res["agg_match"])

    ct_bits = 2 * N * Q.bit_length()
    res.update(ct_kib=ct_bits / 8 / 1024, expansion=ct_bits / (N * 8),
               rlk_kib=rlk.l * ct_bits / 8 / 1024, pk_kib=ct_bits / 8 / 1024)
    print(f"ciphertext {res['ct_kib']:.1f} KiB, expansion {res['expansion']:.1f}x, "
          f"public key {res['pk_kib']:.1f} KiB, relin key {res['rlk_kib']:.1f} KiB")
    return res


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else None)
