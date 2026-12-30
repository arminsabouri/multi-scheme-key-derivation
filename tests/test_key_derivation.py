from dataclasses import replace
from types import SimpleNamespace

import pytest

from mksd.extended_key import (
    ExtendedKey,
    ExtendedPrivateKey,
    ExtendedPublicKey,
    ExtendedSymmetricKey,
)
from mksd.key_derivation import (
    ckdpriv,
    ckdpub,
    symmetric_key_derivation,
    tweak,
)
from mksd.profile import UnhardenedProfile
from mksd.seed import Seed
from utils import ALG_ID, expected_cxof

PROFILE = SimpleNamespace(
    alg_id=ALG_ID,
    n_key=40,
    to_key=lambda I: b"key" + I,
    deserialize_secret_key=lambda b: b,
    secret_key_identifier=lambda sk: b"secret key identifie",
)


def add(a, b):
    total = int.from_bytes(a, "big") + int.from_bytes(b, "big")
    return (total % 2**256).to_bytes(32, "big")


def triple(a):
    return add(a, add(a, a))


# The public key is 3 * sk mod 2^256, so tweaks carry over to it.
class Unhardened(UnhardenedProfile):
    alg_id = ALG_ID
    n_key = 32
    n_tweak = 32
    len_sk = 32
    len_pk = 32

    def to_key(self, I):
        return I

    def public_key(self, sk):
        return triple(sk)

    def serialize_secret_key(self, sk):
        return sk

    def deserialize_secret_key(self, b):
        return b

    def serialize_public_key(self, pk):
        return pk

    def deserialize_public_key(self, b):
        return b

    def public_key_identifier(self, pk):
        return pk[-20:]

    def tweak_secret(self, sk_par, I):
        return add(sk_par, I)

    def tweak_public(self, pk_par, I):
        return add(pk_par, triple(I))


UNHARDENED_PROFILE = Unhardened()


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


def test_symmetric_derive_child():
    master = Seed(bytes(16)).master_extended_key(PROFILE, "txsk")
    child = master.derive_child(7)
    sk_i = symmetric_key_derivation(PROFILE, master.extended_key.key_data, 7)
    assert child == ExtendedSymmetricKey(
        PROFILE, ExtendedKey("txsk", ALG_ID, 1, b"secr", 7, bytes(32), sk_i)
    )
    assert child.derive_child(0).extended_key.depth == 2


def test_symmetric_derive_child_with_public_key_identifier():
    master = Seed(bytes(16)).master_extended_key(UNHARDENED_PROFILE)
    pk_par = triple(master.extended_key.key_data)
    assert master.derive_child(0).extended_key.parent_fingerprint == pk_par[-20:-16]


def test_private_and_public_derive_child_match():
    sk, cc = b"\x02" * 32, b"\x04" * 32
    key = ExtendedKey("xsk", ALG_ID, 1, bytes(4), 0, cc, sk)
    private = ExtendedPrivateKey(UNHARDENED_PROFILE, key)
    public = ExtendedPublicKey(
        UNHARDENED_PROFILE, replace(key, hrp="xpk", key_data=triple(sk))
    )
    for i in (5, 2**64 - 1):
        pk_par = public.extended_key.key_data
        private, public = private.derive_child(i), public.derive_public_child(i)
        key = private.extended_key
        assert key.child_number == i
        assert key.parent_fingerprint == pk_par[-20:-16]
        assert public.extended_key == replace(
            key, hrp="xpk", key_data=triple(key.key_data)
        )
    assert key.depth == 3


def test_derive_child_rejects_depth_255():
    symmetric = ExtendedKey("xsk", ALG_ID, 255, bytes(4), 0, bytes(32), b"\x02" * 32)
    private = replace(symmetric, chain_code=b"\x04" * 32)
    public = replace(private, hrp="xpk")
    for derive in (
        ExtendedSymmetricKey(PROFILE, symmetric).derive_child,
        ExtendedPrivateKey(UNHARDENED_PROFILE, private).derive_child,
        ExtendedPublicKey(UNHARDENED_PROFILE, public).derive_public_child,
    ):
        with pytest.raises(ValueError, match="depth 255"):
            derive(0)


@pytest.mark.parametrize("hrp, public_hrp", [("xsk", "xpk"), ("txsk", "txpk")])
def test_seed_to_public_child(hrp, public_hrp):
    master = Seed(bytes(16)).master_extended_key(UNHARDENED_PROFILE, hrp)
    symmetric = master.derive_child(44)
    private = symmetric.to_extended_private_key()
    sk = symmetric.extended_key.key_data
    cc = expected_cxof("chain-code", sk, 32)
    assert private.extended_key == replace(symmetric.extended_key, chain_code=cc)
    public = private.to_extended_public_key()
    assert public.extended_key == replace(
        private.extended_key, hrp=public_hrp, key_data=triple(sk)
    )
    child = private.derive_child(1)
    assert child.to_extended_public_key() == public.derive_public_child(1)
    assert child.extended_key.key_data == ckdpriv(UNHARDENED_PROFILE, sk, None, 1)[0]


def test_private_key_encoding():
    master = Seed(bytes(16)).master_extended_key(UNHARDENED_PROFILE)
    private = master.to_extended_private_key()
    for key in (private, private.derive_child(0)):
        assert ExtendedPrivateKey.decode(key.encode(), UNHARDENED_PROFILE) == key


def test_to_extended_private_key_requires_unhardened_support():
    with pytest.raises(ValueError):
        Seed(bytes(16)).master_extended_key(PROFILE).to_extended_private_key()
