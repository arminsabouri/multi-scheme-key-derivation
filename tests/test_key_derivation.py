from types import SimpleNamespace

import pytest

from mksd.extended_key import ExtendedKey, ExtendedSymmetricKey
from mksd.key_derivation import (
    ckdpriv,
    ckdpub,
    symmetric_key_derivation,
    tweak,
)
from mksd.seed import Seed
from utils import ALG_ID, expected_cxof

PROFILE = SimpleNamespace(
    alg_id=ALG_ID,
    n_key=40,
    to_key=lambda I: b"key" + I,
    deserialize_secret_key=lambda b: b,
)


def add(a, b):
    total = int.from_bytes(a, "big") + int.from_bytes(b, "big")
    return (total % 2**256).to_bytes(32, "big")


def triple(a):
    return add(a, add(a, a))


# The public key is 3 * sk mod 2^256, so tweaks carry over to it.
UNHARDENED_PROFILE = SimpleNamespace(
    alg_id=ALG_ID,
    n_tweak=32,
    public_key=triple,
    tweak_secret=add,
    tweak_public=lambda pk_par, I: add(pk_par, triple(I)),
)


@pytest.mark.parametrize("hrp", ["xsk", "txsk"])
@pytest.mark.parametrize("length", [16, 64])
def test_master_extended_key_matches_definition(length, hrp):
    S = b"\x01" * length
    sk_m = b"key" + expected_cxof("master-derivation", S, 40)
    master = Seed(S).master_extended_key(PROFILE, hrp)
    assert master == ExtendedSymmetricKey(
        PROFILE, ExtendedKey(hrp, ALG_ID, 0, bytes(4), 0, bytes(32), sk_m)
    )
    assert ExtendedSymmetricKey.decode(master.encode(), PROFILE) == master


@pytest.mark.parametrize("length", [15, 65])
def test_master_extended_key_rejects_seed_length(length):
    with pytest.raises(ValueError):
        Seed(bytes(length)).master_extended_key(PROFILE)


def test_master_extended_key_rejects_public_hrp():
    with pytest.raises(ValueError):
        Seed(bytes(16)).master_extended_key(PROFILE, "xpk")


@pytest.mark.parametrize("i", [0, 1, 2**64 - 1])
def test_symmetric_key_derivation_matches_definition(i):
    sk_par = b"\x02" * 32
    data = sk_par + i.to_bytes(8, "big")
    sk_i = b"key" + expected_cxof("ckdpriv-hardened", data, 40)
    assert symmetric_key_derivation(PROFILE, sk_par, i) == sk_i


def test_tweak_matches_definition():
    pk_par, cc_par, i = b"\x03" * 32, b"\x04" * 32, 2**64 - 1
    data = cc_par + pk_par + i.to_bytes(8, "big")
    out = expected_cxof("tweak", data, 64)
    assert tweak(UNHARDENED_PROFILE, pk_par, cc_par, i) == (out[:32], out[32:])


def test_ckdpriv_derives_chain_code_from_secret_key():
    sk_par = b"\x02" * 32
    cc_par = expected_cxof("chain-code", sk_par, 32)
    child = ckdpriv(UNHARDENED_PROFILE, sk_par, None, 1)
    assert child == ckdpriv(UNHARDENED_PROFILE, sk_par, cc_par, 1)


def test_ckdpriv_and_ckdpub_derive_matching_keys():
    sk, cc = b"\x02" * 32, b"\x04" * 32
    pk, cc_pub = triple(sk), cc
    for i in (0, 1, 2**64 - 1):
        sk_par = sk
        sk, cc = ckdpriv(UNHARDENED_PROFILE, sk, cc, i)
        pk, cc_pub = ckdpub(UNHARDENED_PROFILE, pk, cc_pub, i)
        assert sk != sk_par
        assert (triple(sk), cc) == (pk, cc_pub)
