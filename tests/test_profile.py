import pytest

from mksd.profile import Profile, UnhardenedProfile


class Hardened(Profile):
    def to_key(self, I):
        return I

    def public_key(self, sk):
        return sk


class MissingTweaks(Hardened, UnhardenedProfile):
    pass


def test_profile_does_not_require_tweaks():
    Hardened()


@pytest.mark.parametrize("profile", [Profile, UnhardenedProfile, MissingTweaks])
def test_profile_requires_its_functions(profile):
    with pytest.raises(TypeError):
        profile()
