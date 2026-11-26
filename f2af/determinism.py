"""Process-wide seeding of Python random and NumPy's legacy global RNG.

Seeds support repeatable pseudorandom inputs; they do not establish an exact
replay of the historical experiment. The archived run lacks its dirty source
diff/digest, and filesystem tools and environment affect image construction.
Cryptographic salt and nonce generation intentionally remain random, so
ciphertexts need not be byte-identical. hashlib is deterministic hashing,
not an RNG. PYTHONHASHSEED set here affects new processes only; it does not
change the current interpreter's hash seed. Repeated calls re-seed the RNGs.
"""

from __future__ import annotations

import os
import random

# Module-level cache of the current seed so we can detect idempotent re-calls.
_CURRENT_SEED: int | None = None


def set_global_seed(seed: int) -> None:
    """
    Seed Python random and the NumPy legacy global RNG.

    Parameters
    ----------
    seed : int
        Non-negative integer used as the root entropy for all RNGs.

    Notes
    -----
    - Setting ``PYTHONHASHSEED`` after interpreter startup does not change hash order in the current process; set it in the shell before execution when subprocess hash order matters.
    - ``cryptography`` and any AES-GCM nonces are intentionally NOT
      re-seeded; doing so would make nonce reuse possible and invalidate
      the nonce-uniqueness assumptions of authenticated encryption.
    """
    global _CURRENT_SEED
    if seed < 0:
        raise ValueError("seed must be non-negative")

    # Standard-library random
    random.seed(seed)

    # NumPy legacy RandomState — seeded for reproducibility of any code that
    # calls np.random.* directly.  np.random.seed() is the legacy global
    # seeding API and still works correctly; the warning it emits under
    # NumPy ≥2.0 is suppressed because determinism.py is infrastructure code
    # and the caller controls the seed explicitly.
    try:
        import warnings

        import numpy as np

        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            np.random.seed(seed)
    except ImportError:  # pragma: no cover — numpy is required; defensive
        pass

    # Subprocess dict-hash stability
    os.environ["PYTHONHASHSEED"] = str(seed)

    _CURRENT_SEED = seed


def current_seed() -> int | None:
    """Return the seed most recently passed to :func:`set_global_seed`."""
    return _CURRENT_SEED


__all__ = ["set_global_seed", "current_seed"]
