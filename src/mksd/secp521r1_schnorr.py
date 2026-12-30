"""Schnorr signature scheme for secp521r1.

Taken from the reference implementation of bip-schnorr-secp521r1.md, without
its test vector runner and its cSHAKE128 and SHAKE128 functions.

WARNING: This implementation is for demonstration purposes only and _not_ to
be used in production environments. The code is vulnerable to timing attacks,
for example.
"""

from typing import Callable, Optional, Tuple
import hashlib
import secrets

p = 2**521 - 1
n = 0x1FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFA51868783BF2F966B7FCC0148F709A5D03BB5C9B8899C47AEBB6FB71E91386409
b_coeff = 0x51953EB9618E1C9A1F929A21A0B68540EEA2DA725B99B315F3B8B489918EF109E156193951EC7E937B1652C0BD3BB1BF073573DF883D2C34F1EF451FD46B503F00

# Points are tuples of X and Y coordinates and the point at infinity is
# represented by the None keyword.
G = (0xC6858E06B70404E9CD9E3ECB662395B4429C648139053FB521F828AF606B4D3DBAA14B5E77EFE75928FE1DC127A2FFA8DE3348B3C1856A429BF97E7E31C2E5BD66,
     0x11839296A789A3BC0045C8A5FB42C7D1BD998F54449579B446817AFBD17273E662C97EE72995EF42640C550B9013FAD0761353C7086A272C24088BE94769FD16650)

Point = Tuple[int, int]

def tagged_hash(tag: str, msg: bytes) -> bytes:
    tag_hash = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(tag_hash + tag_hash + msg).digest()

def is_infinite(P: Optional[Point]) -> bool:
    return P is None

def x(P: Point) -> int:
    assert not is_infinite(P)
    return P[0]

def y(P: Point) -> int:
    assert not is_infinite(P)
    return P[1]

def point_add(P1: Optional[Point], P2: Optional[Point]) -> Optional[Point]:
    if P1 is None:
        return P2
    if P2 is None:
        return P1
    if (x(P1) == x(P2)) and (y(P1) != y(P2)):
        return None
    if P1 == P2:
        if y(P1) == 0:
            return None
        lam = ((3 * x(P1) * x(P1) - 3) * pow(2 * y(P1), -1, p)) % p
    else:
        lam = ((y(P2) - y(P1)) * pow(x(P2) - x(P1), -1, p)) % p
    x3 = (lam * lam - x(P1) - x(P2)) % p
    return (x3, (lam * (x(P1) - x3) - y(P1)) % p)

def point_mul(P: Optional[Point], k: int) -> Optional[Point]:
    R = None
    for i in range(521):
        if (k >> i) & 1:
            R = point_add(R, P)
        P = point_add(P, P)
    return R

def point_negate(P: Point) -> Point:
    return (x(P), (p - y(P)) % p)

def int_to_bytes(x: int, length: int) -> bytes:
    return x.to_bytes(length, byteorder="big")

def xor_bytes(b0: bytes, b1: bytes) -> bytes:
    assert len(b0) == len(b1)
    return bytes(x ^ y for (x, y) in zip(b0, b1))

def int_from_bytes(b: bytes) -> int:
    return int.from_bytes(b, byteorder="big")

#
# Encodings.
#
# The first byte of every encoding is a header byte with the following bits:
#   Bit 0: bit 520 of the X coordinate of the point
#   Bit 1: the parity of the Y coordinate of the point
#   Bit 2: bit 520 of the scalar
#   Bit 3: set if the encoding contains a point
#   Bit 4: set if the encoding contains a scalar
#

def point_to_bytes(P: Point) -> bytes:
    return bytes([8 + 2 * (y(P) % 2) + (x(P) >> 520)]) + int_to_bytes(x(P) % 2**520, 65)

def scalar_to_bytes(s: int) -> bytes:
    assert 0 <= s < n
    return bytes([16 + 4 * (s >> 520)]) + int_to_bytes(s % 2**520, 65)

def sig_to_bytes(R: Point, s: int) -> bytes:
    R_bytes = point_to_bytes(R)
    s_bytes = scalar_to_bytes(s)
    return bytes([R_bytes[0] + s_bytes[0]]) + R_bytes[1:] + s_bytes[1:]

def point_from_bytes(b: bytes) -> Optional[Point]:
    assert len(b) == 66
    h = b[0]
    if h < 8 or h > 11:
        return None
    u = 2**520 * (h % 2) + int_from_bytes(b[1:66])
    if u >= p:
        return None
    c = (pow(u, 3, p) - 3 * u + b_coeff) % p
    y = pow(c, (p + 1) // 4, p)
    if pow(y, 2, p) != c:
        return None
    return (u, y if y % 2 == (h // 2) % 2 else p - y)

def scalar_from_bytes_checked(b: bytes) -> Optional[int]:
    assert len(b) == 66
    h = b[0]
    if h != 16 and h != 20:
        return None
    s = 2**520 * ((h - 16) // 4) + int_from_bytes(b[1:66])
    if s >= n:
        return None
    return s

def scalar_from_bytes_nonzero_checked(b: bytes) -> Optional[int]:
    s = scalar_from_bytes_checked(b)
    if s is None or s == 0:
        return None
    return s

def sig_from_bytes(b: bytes) -> Optional[Tuple[Point, int]]:
    assert len(b) == 131
    h = b[0]
    if h < 24 or h > 31:
        return None
    R = point_from_bytes(bytes([h & 11]) + b[1:66])
    s = scalar_from_bytes_checked(bytes([h & 20]) + b[66:131])
    if R is None or s is None:
        return None
    return (R, s)

#
# Customizable extendable-output functions.
#
# The nonce derivation uses xsha256. Signers may replace it by another
# customizable extendable-output function.
#

CXOF = Callable[[str, bytes, int], bytes]

def xsha256(tag: str, msg: bytes, length: int) -> bytes:
    if len(msg) >= 2**32:
        raise ValueError('The input of xsha256 must be shorter than 2^32 bytes.')
    prefix = int_to_bytes(len(msg), 4) + msg
    out = b''.join(tagged_hash(tag, prefix + int_to_bytes(i, 4)) for i in range((length + 31) // 32))
    return out[:length]

#
# Schnorr signatures.
#

def seckey_to_int(seckey: bytes) -> int:
    if len(seckey) != 66:
        raise ValueError('The secret key must be a 66-byte array.')
    d = scalar_from_bytes_nonzero_checked(seckey)
    if d is None:
        raise ValueError('The secret key must be the encoding of an integer in the range 1..n-1.')
    return d

def schnorr_seckey_gen() -> bytes:
    d = int_from_bytes(secrets.token_bytes(66)) % 2**521
    if d == 0 or d >= n:
        raise RuntimeError('Failure. This happens only with negligible probability.')
    return scalar_to_bytes(d)

def schnorr_pubkey_gen(seckey: bytes) -> bytes:
    d = seckey_to_int(seckey)
    P = point_mul(G, d)
    assert P is not None
    return point_to_bytes(P)

def schnorr_sign(msg: bytes, seckey: bytes, aux_rand: bytes, xof: CXOF = xsha256) -> bytes:
    d = seckey_to_int(seckey)
    if len(aux_rand) != 32:
        raise ValueError('aux_rand must be 32 bytes instead of %i.' % len(aux_rand))
    P = point_mul(G, d)
    assert P is not None
    mask = xof("secp521r1-schnorr/aux", aux_rand + point_to_bytes(P), 66)
    t = xor_bytes(int_to_bytes(d, 66), mask)
    k = int_from_bytes(xof("secp521r1-schnorr/nonce", t + point_to_bytes(P) + msg, 66)) % 2**521
    if k == 0 or k >= n:
        raise RuntimeError('Failure. This happens only with negligible probability.')
    R = point_mul(G, k)
    assert R is not None
    e = int_from_bytes(tagged_hash("secp521r1-schnorr/challenge", point_to_bytes(R) + point_to_bytes(P) + msg))
    sig = sig_to_bytes(R, (k + e * d) % n)
    if not schnorr_verify(msg, point_to_bytes(P), sig):
        raise RuntimeError('The created signature does not pass verification.')
    return sig

def schnorr_verify(msg: bytes, pubkey: bytes, sig: bytes) -> bool:
    if len(pubkey) != 66:
        raise ValueError('The public key must be a 66-byte array.')
    if len(sig) != 131:
        raise ValueError('The signature must be a 131-byte array.')
    P = point_from_bytes(pubkey)
    if P is None:
        return False
    R_s = sig_from_bytes(sig)
    if R_s is None:
        return False
    (R, s) = R_s
    e = int_from_bytes(tagged_hash("secp521r1-schnorr/challenge", point_to_bytes(R) + point_to_bytes(P) + msg))
    if point_mul(G, s) != point_add(R, point_mul(P, e)):
        return False
    return True
