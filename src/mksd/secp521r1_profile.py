"""Algorithm profile for the secp521r1 Schnorr signature scheme."""

from mksd.cxof import cxof
from mksd.profile import UnhardenedProfile
from mksd.secp521r1_schnorr import (
    G,
    Point,
    point_add,
    point_mul,
    scalar_to_bytes,
    seckey_to_int,
    point_to_bytes,
    point_from_bytes,
    int_from_bytes,
    n,
)


class Secp521r1Profile(UnhardenedProfile[int, Point]):
    len_sk = 66
    len_pk = 66
    n_tweak = 66
    n_key = 66
    alg_id = 0

    def to_key(self, I: bytes) -> bytes:
        sk = int_from_bytes(I) % 2**521
        if sk == 0 or sk >= n:
            raise ValueError("The secret key must be in the range 1..n-1.")

        return self.serialize_secret_key(sk)

    def public_key(self, sk: bytes) -> bytes:
        scalar = self.deserialize_secret_key(sk)
        P = point_mul(G, scalar)
        assert P is not None
        return self.serialize_public_key(P)

    def serialize_secret_key(self, sk: int) -> bytes:
        return scalar_to_bytes(sk)

    def deserialize_secret_key(self, b: bytes) -> int:
        return seckey_to_int(b)

    def serialize_public_key(self, pk: Point) -> bytes:
        return point_to_bytes(pk)

    def deserialize_public_key(self, b: bytes) -> Point:
        if len(b) != self.len_pk:
            raise ValueError("The public key must be a 66-byte array.")
        P = point_from_bytes(b)
        if P is None:
            raise ValueError("The public key is invalid.")
        return P

    def public_key_identifier(self, pk: bytes) -> bytes:
        return cxof(self.alg_id, "key-identifier", pk, 20)

    def tweak_secret(self, sk_par: bytes, I: bytes) -> bytes:
        scalar = self.deserialize_secret_key(sk_par)
        t = int_from_bytes(I) % 2**521
        if t == 0 or t >= n:
            raise ValueError("The tweak must be in the range 1..n-1.")

        d = (scalar + t) % n
        if d == 0:
            raise ValueError("The child secret key is zero.")
        return scalar_to_bytes(d)

    def tweak_public(self, pk_par: bytes, I: bytes) -> bytes:
        point = self.deserialize_public_key(pk_par)
        t = int_from_bytes(I) % 2**521
        if t == 0 or t >= n:
            raise ValueError("The tweak must be in the range 1..n-1.")
        tG = point_mul(G, t)
        Q = point_add(point, tG)
        if Q is None:
            raise ValueError("The child public key is the point at infinity.")

        return point_to_bytes(Q)
