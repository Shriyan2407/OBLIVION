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
# q = 1004535809 = 479 * 2^21 + 1 is a well-known NTT prime. Since 2^21 is a
# multiple of 2n = 512, we have q = 1 mod 2n, which the NTT stage will need.
# With t = 256 the noise budget (delta ~ 3.9 million) is enormous, so many
# additions decrypt correctly -- clarity over tightness, for now.
DEFAULT = Params(n=256, q=1004535809, t=256)
