from dataclasses import replace

import pytest

from mksd.bech32m import Encoding, bech32_decode, bech32_encode, convertbits
from mksd.extended_key import (
    ExtendedKey,
    ExtendedPrivateKey,
    ExtendedPublicKey,
    ExtendedSymmetricKey,
)
from mksd.profile import UnhardenedProfile

CC = b"\x07" * 32
MASTER = ExtendedKey("xsk", 2, 0, bytes(4), 0, bytes(32), b"\x01" * 32)
SECRET = ExtendedKey("txsk", 2, 3, b"\x01\x02\x03\x04", 2**64 - 1, CC, b"\x01" * 32)
PUBLIC = replace(SECRET, hrp="xpk", key_data=b"\x02" * 33)


def is_valid_secret(sk):
    return len(sk) == 32


def is_valid_public(pk):
    return len(pk) == 33


def decode(s):
    return ExtendedKey.decode(s, 2, is_valid_secret, is_valid_public)


def payload_of(key):
    _, data, _ = bech32_decode(key.encode())
    return bytes(convertbits(data, 5, 8, False))


def encode_payload(hrp, payload, spec=Encoding.BECH32M):
    return bech32_encode(hrp, convertbits(payload, 8, 5), spec)


@pytest.mark.parametrize("key", [MASTER, SECRET, PUBLIC, replace(PUBLIC, hrp="txpk")])
def test_round_trip(key):
    s = key.encode()
    assert decode(s) == key
    assert decode(s.upper()) == key


def test_serialization_layout():
    assert SECRET.encode().startswith("txsk1")
    assert payload_of(SECRET).hex() == (
        "00" + "00000002" + "03" + "01020304" + "ff" * 8 + "07" * 32 + "01" * 32
    )


@pytest.mark.parametrize(
    "key",
    [
        replace(MASTER, alg_id=3),
        replace(PUBLIC, chain_code=bytes(32)),
        replace(SECRET, depth=0),
        replace(SECRET, key_data=PUBLIC.key_data),
        replace(PUBLIC, key_data=SECRET.key_data),
    ],
)
def test_decoding_rules(key):
    with pytest.raises(ValueError):
        decode(key.encode())


def test_decode_without_unhardened_support():
    assert ExtendedKey.decode(MASTER.encode(), 2, is_valid_secret) == MASTER
    for key in (PUBLIC, SECRET):
        with pytest.raises(ValueError):
            ExtendedKey.decode(key.encode(), 2, is_valid_secret)


def test_decode_rejects_version_hrp_and_bech32():
    payload = payload_of(MASTER)
    for s in (
        encode_payload("xsk", b"\x01" + payload[1:]),
        encode_payload("x", payload),
        encode_payload("xsk", payload, Encoding.BECH32),
    ):
        with pytest.raises(ValueError):
            decode(s)


def test_decode_rejects_malformed_strings():
    s = MASTER.encode()
    typo = s[:-1] + ("q" if s[-1] != "q" else "p")
    for bad in ("", "xsk1", typo, s[:-1] + s[-1].upper() + "Q", "X" + s[1:]):
        with pytest.raises(ValueError):
            decode(bad)


def test_encode_rejects_more_than_1023_characters():
    with pytest.raises(ValueError):
        replace(MASTER, key_data=bytes(600)).encode()


class Unhardened(UnhardenedProfile):
    alg_id = 2

    def to_key(self, I):
        return I

    def public_key(self, sk):
        return b"\x02" + sk

    def tweak_secret(self, sk_par, I):
        return sk_par

    def tweak_public(self, pk_par, I):
        return pk_par

    def serialize_secret_key(self, sk):
        return sk

    def deserialize_secret_key(self, b):
        if len(b) != 32:
            raise ValueError("invalid secret key")
        return b

    def serialize_public_key(self, pk):
        return pk

    def deserialize_public_key(self, b):
        if len(b) != 33:
            raise ValueError("invalid public key")
        return b


@pytest.mark.parametrize(
    "cls, key",
    [
        (ExtendedPublicKey, PUBLIC),
        (ExtendedPrivateKey, SECRET),
        (ExtendedSymmetricKey, MASTER),
    ],
)
def test_wrapper_encode_and_decode(cls, key):
    profile = Unhardened()
    wrapper = cls(profile, key)
    assert wrapper.encode() == key.encode()
    assert cls.decode(key.encode(), profile) == wrapper


@pytest.mark.parametrize(
    "cls, key",
    [
        (ExtendedPublicKey, MASTER),
        (ExtendedPublicKey, SECRET),
        (ExtendedPublicKey, replace(PUBLIC, key_data=b"\x02" * 32)),
        (ExtendedPrivateKey, MASTER),
        (ExtendedPrivateKey, PUBLIC),
        (ExtendedPrivateKey, replace(SECRET, key_data=b"\x01" * 33)),
        (ExtendedSymmetricKey, SECRET),
        (ExtendedSymmetricKey, PUBLIC),
        (ExtendedSymmetricKey, replace(MASTER, key_data=b"\x01" * 33)),
    ],
)
def test_wrapper_decode_rejects(cls, key):
    with pytest.raises(ValueError):
        cls.decode(key.encode(), Unhardened())


@pytest.mark.parametrize(
    "cls, key",
    [
        (ExtendedPublicKey, SECRET),
        (ExtendedPublicKey, replace(PUBLIC, chain_code=bytes(32))),
        (ExtendedPublicKey, replace(PUBLIC, alg_id=3)),
        (ExtendedPrivateKey, MASTER),
        (ExtendedPrivateKey, PUBLIC),
        (ExtendedPrivateKey, replace(SECRET, alg_id=3)),
        (ExtendedSymmetricKey, SECRET),
        (ExtendedSymmetricKey, replace(MASTER, hrp="xpk")),
        (ExtendedSymmetricKey, replace(MASTER, alg_id=3)),
    ],
)
def test_wrapper_rejects_wrong_key(cls, key):
    with pytest.raises(ValueError):
        cls(Unhardened(), key)
