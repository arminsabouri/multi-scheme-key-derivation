"""Symmetric and unhardened key derivation."""

from mksd.cxof import cxof
from mksd.profile import Profile, UnhardenedProfile


def master_key_gen(profile: Profile, S: bytes) -> bytes:
    if not 16 <= len(S) <= 64:
        raise ValueError("The seed must be 16 to 64 bytes.")
    return profile.to_key(cxof(profile.alg_id, "master-derivation", S, profile.n_key))


def symmetric_key_derivation(profile: Profile, sk_par: bytes, i: int) -> bytes:
    data = sk_par + i.to_bytes(8, "big")
    return profile.to_key(cxof(profile.alg_id, "ckd-sym", data, profile.n_key))


def secret_key_identifier(profile: Profile, sk: bytes) -> bytes:
    return cxof(profile.alg_id, "secret-key-identifier", sk, 20)


def public_key_identifier(profile: Profile, pk: bytes) -> bytes:
    return cxof(profile.alg_id, "public-key-identifier", pk, 20)


def tweak(
    profile: UnhardenedProfile, pk_par: bytes, cc_par: bytes, i: int
) -> tuple[bytes, bytes]:
    """Return the tweak and the child chain code."""
    n_tweak = profile.n_tweak
    data = pk_par + i.to_bytes(8, "big")
    # Read extra 32 Bytes for the chain code
    out = cxof(profile.alg_id, "tweak", data, n_tweak + 32, cc_par)
    return out[:n_tweak], out[n_tweak:]


def chain_code(profile: UnhardenedProfile, sk: bytes) -> bytes:
    """`sk` must be derived by symmetric key derivation."""
    return cxof(profile.alg_id, "chain-code", sk, 32)


def ckdpriv(
    profile: UnhardenedProfile, sk_par: bytes, cc_par: bytes | None, i: int
) -> tuple[bytes, bytes]:
    """`cc_par` may be None only if `sk_par` was derived by symmetric key derivation."""
    if cc_par is None:
        cc_par = chain_code(profile, sk_par)
    I, cc_i = tweak(profile, profile.public_key(sk_par), cc_par, i)
    return profile.tweak_secret(sk_par, I), cc_i


def ckdpub(
    profile: UnhardenedProfile, pk_par: bytes, cc_par: bytes, i: int
) -> tuple[bytes, bytes]:
    I, cc_i = tweak(profile, pk_par, cc_par, i)
    return profile.tweak_public(pk_par, I), cc_i
