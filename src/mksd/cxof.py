"""Customizable Extendable Output Function (cXOF)."""

from mksd.secp521r1_schnorr import xsha256

BIP_ID = "BIP???"


def cxof(
    alg_id: int, tag: str, data: bytes, n: int, salt: bytes | None = None
) -> bytes:
    """Return a pseudo-random byte sequence of length `n`."""
    if not 1 <= n <= 2**37:
        raise ValueError("n must be in the range 1..2^37.")
    name = f"{BIP_ID}/{tag}/{alg_id.to_bytes(4, 'big').hex()}"
    if salt is not None:
        if len(salt) != 32:
            raise ValueError("The salt must be a 32-byte array.")
        data = salt + data
    return xsha256(name, data, n)
