"""Symmetric and unhardened key derivation."""

from mksd.cxof import cxof
from mksd.profile import Profile, UnhardenedProfile


def master_key_gen(profile: Profile, S: bytes) -> bytes:
    if not 16 <= len(S) <= 64:
        raise ValueError("The seed must be 16 to 64 bytes.")
    return profile.to_key(cxof(profile.alg_id, "master-derivation", S, profile.n_key))


def symmetric_key_derivation(profile: Profile, sk_par: bytes, i: int) -> bytes:
    data = sk_par + i.to_bytes(8, "big")
    return profile.to_key(cxof(profile.alg_id, "ckdpriv-hardened", data, profile.n_key))


def tweak(
    profile: UnhardenedProfile, pk_par: bytes, cc_par: bytes, i: int
) -> tuple[bytes, bytes]:
    """Return the tweak and the child chain code."""
    raise NotImplementedError


def ckdpriv(
    profile: UnhardenedProfile, sk_par: bytes, cc_par: bytes | None, i: int
) -> tuple[bytes, bytes]:
    """`cc_par` may be None only if `sk_par` was derived by symmetric key derivation."""
    raise NotImplementedError


def ckdpub(
    profile: UnhardenedProfile, pk_par: bytes, cc_par: bytes, i: int
) -> tuple[bytes, bytes]:
    raise NotImplementedError
