from types import SimpleNamespace

import pytest

from mksd.extended_key import ExtendedKey, ExtendedSymmetricKey
from mksd.key_derivation import symmetric_key_derivation
from mksd.seed import Seed
from utils import ALG_ID, expected_cxof

PROFILE = SimpleNamespace(
    alg_id=ALG_ID,
    n_key=40,
    to_key=lambda I: b"key" + I,
    deserialize_secret_key=lambda b: b,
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
