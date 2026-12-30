import pytest

from mksd.cxof import cxof
from utils import ALG_ID, expected_cxof


def test_cxof_matches_definition():
    salt = b"\x01" * 32
    expected = expected_cxof("tweak", salt + b"data", 40)
    assert cxof(ALG_ID, "tweak", b"data", 40, salt) == expected


@pytest.mark.parametrize("n", [0, 2**37 + 1])
def test_cxof_rejects_output_length(n):
    with pytest.raises(ValueError):
        cxof(1, "tweak", b"data", n)


def test_cxof_rejects_salt_length():
    with pytest.raises(ValueError):
        cxof(1, "tweak", b"data", 32, bytes(31))
