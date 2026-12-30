"""Symmetric and unhardened key derivation."""

from mksd.profile import HardenedProfile, UnhardenedProfile


def master_key_gen(profile: HardenedProfile, S: bytes) -> bytes:
    raise NotImplementedError


def ckdpriv_hardened(profile: HardenedProfile, sk_par: bytes, i: int) -> bytes:
    """`sk_par` must not be a secret key derived by `ckdpriv`."""
    raise NotImplementedError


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
