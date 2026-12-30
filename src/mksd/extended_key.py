"""Extended Key Serialization."""

from dataclasses import dataclass


@dataclass(frozen=True)
class ExtendedKey:
    hrp: str
    alg_id: int
    depth: int
    parent_fingerprint: bytes
    child_number: int
    chain_code: bytes
    key_data: bytes


def encode(key: ExtendedKey) -> str:
    raise NotImplementedError


def decode(s: str) -> ExtendedKey:
    raise NotImplementedError
