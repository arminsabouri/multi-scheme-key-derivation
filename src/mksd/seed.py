from mksd.extended_key import SECRET_HRPS, ExtendedKey, ExtendedSymmetricKey
from mksd.key_derivation import master_key_gen
from mksd.profile import Profile


class Seed:
    S: bytes

    def __init__(self, S: bytes):
        self.S = S

    def master_extended_key(
        self, profile: Profile, hrp: str = "xsk"
    ) -> ExtendedSymmetricKey:
        """Raise ValueError if the seed is not 16 to 64 bytes or `hrp` is not secret."""
        if hrp not in SECRET_HRPS:
            raise ValueError("The HRP must be xsk or txsk.")
        extended_key = ExtendedKey(
            hrp=hrp,
            alg_id=profile.alg_id,
            depth=0,
            parent_fingerprint=bytes(4),
            child_number=0,
            chain_code=bytes(32),
            key_data=master_key_gen(profile, self.S),
        )
        return ExtendedSymmetricKey(profile, extended_key)
