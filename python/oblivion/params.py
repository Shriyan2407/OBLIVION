"""Parameters for the BFV-style scheme.

The ring is R_q = Z_q[X] / (X^n + 1). Three numbers define a parameter set:

  n  - ring degree (a power of two); the number of coefficients.
  q  - ciphertext modulus. Chosen here as an NTT-friendly prime
       (q = 1 mod 2n) so the later NTT stage can reuse the same q.
  t  - plaintext modulus. Plaintext coefficients live in [0, t).

`delta = floor(q / t)` is the scaling factor that lifts a plaintext into the
high-order bits of a ciphertext, leaving room underneath for the noise that
every homomorphic operation adds.
"""

from dataclasses import dataclass


@dataclass(frozen=True)
class Params:
    n: int
    q: int
    t: int

    @property
    def delta(self) -> int:
        """Scaling factor floor(q / t)."""
        return self.q // self.t


# Default educational parameter set.
#
# q = 1125899906844161 is a 51-bit prime with q = 1 (mod 2n), 2n = 512, so the
# later NTT stage can reuse it. The large modulus gives a big noise budget
# (delta ~ 2^43), which is what makes homomorphic *multiplication* decrypt
# correctly: a product roughly squares the ciphertext noise, so leveled FHE
# needs far more headroom than addition alone.
DEFAULT = Params(n=256, q=1125899906844161, t=256)
