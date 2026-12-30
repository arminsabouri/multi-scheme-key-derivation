import pytest

from mksd.profile import Profile


def test_profile_requires_to_key_and_public_key():
    with pytest.raises(TypeError):
        Profile()
