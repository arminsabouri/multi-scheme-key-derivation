from mksd.secp521r1_schnorr import (
    G,
    n,
    point_from_bytes,
    point_mul,
    point_negate,
    point_to_bytes,
    schnorr_pubkey_gen,
    schnorr_seckey_gen,
    schnorr_sign,
    schnorr_verify,
)


def test_curve_constants():
    assert n.bit_length() == 521
    assert point_from_bytes(point_to_bytes(G)) == G
    assert point_mul(G, n - 1) == point_negate(G)


def test_sign_and_verify():
    seckey = schnorr_seckey_gen()
    pubkey = schnorr_pubkey_gen(seckey)
    sig = schnorr_sign(b"msg", seckey, bytes(32))
    assert schnorr_verify(b"msg", pubkey, sig)
    assert not schnorr_verify(b"other", pubkey, sig)
