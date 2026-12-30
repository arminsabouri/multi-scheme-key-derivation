import hashlib

ALG_ID = 0xAB


def expected_cxof(tag: str, data: bytes, n: int) -> bytes:
    """cXOF for ALG_ID, written out from the spec without using mksd."""
    name = hashlib.sha256(f"BIP???/{tag}/000000ab".encode()).digest()
    msg = len(data).to_bytes(4, "big") + data
    out = b""
    for i in range(n // 32 + 1):
        out += hashlib.sha256(name + name + msg + i.to_bytes(4, "big")).digest()
    return out[:n]
