import pytest

from mksd.extended_key import ExtendedPrivateKey, ExtendedPublicKey
from mksd.secp521r1_profile import Secp521r1Profile
from mksd.secp521r1_schnorr import n, scalar_to_bytes
from mksd.seed import Seed
from utils import expected_cxof

PROFILE = Secp521r1Profile()


def test_public_key_identifier():
    pk = PROFILE.public_key(PROFILE.to_key(b"\x01" * 66))
    expected = expected_cxof("key-identifier", pk, 20, "00000000")
    assert PROFILE.public_key_identifier(pk) == expected


def extended_private_key():
    master = Seed(bytes(16)).master_extended_key(PROFILE)
    return master.derive_child(0).to_extended_private_key()


def test_seed_to_public_child():
    private = extended_private_key()
    public = private.to_extended_public_key()
    for i in (0, 2**64 - 1):
        pk_par = public.extended_key.key_data
        private = private.derive_child(i)
        public = public.derive_public_child(i)
        assert private.to_extended_public_key() == public
        fingerprint = PROFILE.public_key_identifier(pk_par)[:4]
        assert public.extended_key.parent_fingerprint == fingerprint
    assert ExtendedPrivateKey.decode(private.encode(), PROFILE) == private
    assert ExtendedPublicKey.decode(public.encode(), PROFILE) == public


def test_tweak_rejects_zero_child():
    sk_par = scalar_to_bytes(5)
    I = (n - 5).to_bytes(66, "big")
    with pytest.raises(ValueError):
        PROFILE.tweak_secret(sk_par, I)
    with pytest.raises(ValueError):
        PROFILE.tweak_public(PROFILE.public_key(sk_par), I)
