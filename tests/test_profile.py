import pytest

from mksd.profile import HardenedProfile, UnhardenedProfile


class Hardened(HardenedProfile):
    def to_key(self, I):
        return I

    def public_key(self, sk):
        return sk


class MissingTweaks(Hardened, UnhardenedProfile):
    pass


def test_hardened_profile_does_not_require_tweaks():
    Hardened()


@pytest.mark.parametrize("profile", [HardenedProfile, UnhardenedProfile, MissingTweaks])
def test_profile_requires_its_functions(profile):
    with pytest.raises(TypeError):
        profile()
