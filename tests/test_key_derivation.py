import hashlib
from types import SimpleNamespace

import pytest

from mksd.extended_key import ExtendedKey, ExtendedSymmetricKey
from mksd.key_derivation import symmetric_key_derivation
from mksd.seed import Seed

PROFILE = SimpleNamespace(
    alg_id=0xAB,
    n_key=40,
    to_key=lambda I: b"key" + I,
    deserialize_secret_key=lambda b: b,
)


@pytest.mark.parametrize("hrp", ["xsk", "txsk"])
@pytest.mark.parametrize("length", [16, 64])
def test_master_extended_key_matches_definition(length, hrp):
    S = b"\x01" * length
    name = hashlib.sha256(b"BIP???/master-derivation/000000ab").digest()
    msg = bytes([0, 0, 0, length]) + S
    blocks = [
        hashlib.sha256(name + name + msg + bytes([0, 0, 0, i])).digest()
        for i in range(2)
    ]
    sk_m = b"key" + b"".join(blocks)[:40]
    master = Seed(S).master_extended_key(PROFILE, hrp)
    assert master == ExtendedSymmetricKey(
        PROFILE, ExtendedKey(hrp, 0xAB, 0, bytes(4), 0, bytes(32), sk_m)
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
    name = hashlib.sha256(b"BIP???/ckdpriv-hardened/000000ab").digest()
    msg = bytes([0, 0, 0, 40]) + sk_par + i.to_bytes(8, "big")
    blocks = [
        hashlib.sha256(name + name + msg + bytes([0, 0, 0, j])).digest()
        for j in range(2)
    ]
    sk_i = b"key" + b"".join(blocks)[:40]
    assert symmetric_key_derivation(PROFILE, sk_par, i) == sk_i
