"""Customizable Extendable Output Function (cXOF)."""

from mksd.profile import Profile


def xsha256(name: bytes, data: bytes, n: int) -> bytes:
    raise NotImplementedError


def cxof(
    profile: Profile, tag: str, data: bytes, n: int, salt: bytes | None = None
) -> bytes:
    raise NotImplementedError
