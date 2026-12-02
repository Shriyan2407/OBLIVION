"""BFV-style RLWE public-key encryption with homomorphic addition.

Keys
----
  secret key   s              (ternary, small)
  public key   (p0, p1) with
                 p1 = a                 (uniform random in R_q)
                 p0 = -(a*s + e)  mod q  (e small error)

Encrypt(m), where m is a plaintext with coefficients in [0, t)
-------------------------------------------------------------
  sample u (ternary), e1, e2 (small errors)
      c0 = p0*u + e1 + delta*m   (mod q)
      c1 = p1*u + e2             (mod q)

Decrypt(c0, c1)
---------------
      v = (c0 + c1*s) mod q        # equals delta*m + noise
      m = round(t * v / q) mod t   # divide by delta, rounding the noise away

Why addition is homomorphic
---------------------------
  c0 + c1*s = delta*m + noise, which is *linear* in the ciphertext. Adding two
  ciphertexts coefficient-wise therefore adds their plaintexts:
      Dec( (c0+c0', c1+c1') ) = m + m'   (mod t)
  as long as the combined noise stays below delta/2. (Multiplication is not
  linear and needs extra machinery -- that is the next stage.)
"""

from dataclasses import dataclass
import random

from . import ring
from .params import Params
from .sampling import sample_uniform, sample_ternary, sample_error


@dataclass
class PublicKey:
    p0: list[int]
    p1: list[int]


@dataclass
class SecretKey:
    s: list[int]


# A ciphertext is simply a pair of ring elements (c0, c1).
Ciphertext = tuple[list[int], list[int]]


def keygen(params: Params, rng: random.Random) -> tuple[PublicKey, SecretKey]:
    """Generate a (public key, secret key) pair."""
    n, q = params.n, params.q
    s = sample_ternary(n, q, rng)
    a = sample_uniform(n, q, rng)
    e = sample_error(n, q, rng)

    a_s = ring.poly_mul(a, s, q, n)
    p0 = ring.poly_sub(ring.poly_zero(n), ring.poly_add(a_s, e, q), q)  # -(a*s + e)
    return PublicKey(p0=p0, p1=a), SecretKey(s=s)


def encrypt(params: Params, pk: PublicKey, m: list[int], rng: random.Random) -> Ciphertext:
    """Encrypt a plaintext polynomial m (coefficients taken mod t)."""
    n, q, t = params.n, params.q, params.t
    if len(m) != n:
        raise ValueError(f"plaintext must have {n} coefficients, got {len(m)}")
    delta = params.delta

    u = sample_ternary(n, q, rng)
    e1 = sample_error(n, q, rng)
    e2 = sample_error(n, q, rng)

    scaled = [(delta * (mi % t)) % q for mi in m]              # delta * m
    c0 = ring.poly_add(ring.poly_add(ring.poly_mul(pk.p0, u, q, n), e1, q), scaled, q)
    c1 = ring.poly_add(ring.poly_mul(pk.p1, u, q, n), e2, q)
    return (c0, c1)


def decrypt(params: Params, sk: SecretKey, ct: Ciphertext) -> list[int]:
    """Decrypt a ciphertext back to a plaintext with coefficients in [0, t)."""
    n, q, t = params.n, params.q, params.t
    c0, c1 = ct

    v = ring.poly_add(c0, ring.poly_mul(c1, sk.s, q, n), q)    # delta*m + noise
    # round(t * v / q) mod t, computed with integer arithmetic.
    return [((t * v[i] + q // 2) // q) % t for i in range(n)]


def add(ct1: Ciphertext, ct2: Ciphertext, params: Params) -> Ciphertext:
    """Homomorphic addition: decrypts to the sum of the two plaintexts (mod t)."""
    q = params.q
    return (
        ring.poly_add(ct1[0], ct2[0], q),
        ring.poly_add(ct1[1], ct2[1], q),
    )
