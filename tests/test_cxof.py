import hashlib

import pytest

from mksd.cxof import cxof


def test_cxof_matches_definition():
    name = hashlib.sha256(b"BIP???/tweak/000000ab").digest()
    msg = b"\x00\x00\x00\x24" + b"\x01" * 32 + b"data"
    blocks = [
        hashlib.sha256(name + name + msg + bytes([0, 0, 0, i])).digest()
        for i in range(2)
    ]
    assert cxof(0xAB, "tweak", b"data", 40, b"\x01" * 32) == b"".join(blocks)[:40]


@pytest.mark.parametrize("n", [0, 2**37 + 1])
def test_cxof_rejects_output_length(n):
    with pytest.raises(ValueError):
        cxof(1, "tweak", b"data", n)


def test_cxof_rejects_salt_length():
    with pytest.raises(ValueError):
        cxof(1, "tweak", b"data", 32, bytes(31))
