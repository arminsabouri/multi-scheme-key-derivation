"""Extended Key Serialization."""

from collections.abc import Callable
from dataclasses import dataclass, replace
from typing import Self

from mksd.bech32m import Encoding, bech32_decode, bech32_encode, convertbits
from mksd.key_derivation import (
    chain_code,
    ckdpriv,
    ckdpub,
    symmetric_key_derivation,
)
from mksd.profile import Profile, UnhardenedProfile

VERSION = 0
SECRET_HRPS = ("xsk", "txsk")
PUBLIC_HRPS = ("xpk", "txpk")

MAX_LENGTH = 1023


@dataclass(frozen=True)
class ExtendedKey:
    hrp: str
    alg_id: int
    depth: int
    parent_fingerprint: bytes
    child_number: int
    chain_code: bytes
    key_data: bytes

    def _child(
        self, i: int, key_identifier: bytes, key_data: bytes, chain_code: bytes
    ) -> Self:
        if self.depth == 255:
            raise ValueError("A key at depth 255 has no children.")
        if len(key_identifier) != 20:
            raise ValueError("The key identifier must be a 20-byte array.")
        return replace(
            self,
            depth=self.depth + 1,
            parent_fingerprint=key_identifier[:4],
            child_number=i,
            chain_code=chain_code,
            key_data=key_data,
        )

    def encode(self) -> str:
        if self.hrp not in SECRET_HRPS + PUBLIC_HRPS:
            raise ValueError("The HRP is unknown.")
        if len(self.parent_fingerprint) != 4:
            raise ValueError("The parent fingerprint must be a 4-byte array.")
        if len(self.chain_code) != 32:
            raise ValueError("The chain code must be a 32-byte array.")
        payload = (
            VERSION.to_bytes(1, "big")
            + self.alg_id.to_bytes(4, "big")
            + self.depth.to_bytes(1, "big")
            + self.parent_fingerprint
            + self.child_number.to_bytes(8, "big")
            + self.chain_code
            + self.key_data
        )
        s = bech32_encode(self.hrp, convertbits(payload, 8, 5), Encoding.BECH32M)
        if len(s) > MAX_LENGTH:
            raise ValueError("The extended key exceeds 1023 characters.")
        return s

    @classmethod
    def decode(
        cls,
        s: str,
        alg_id: int,
        is_valid_secret: Callable[[bytes], bool],
        is_valid_public: Callable[[bytes], bool] | None = None,
    ) -> Self:
        """Raise ValueError if a decoding rule rejects the key.

        `is_valid_secret` and `is_valid_public` must check the length and the
        validity of the key data. `is_valid_public` is None if the profile has no
        unhardened support.
        """
        if len(s) > MAX_LENGTH:
            raise ValueError("The extended key exceeds 1023 characters.")
        hrp, data, spec = bech32_decode(s)
        if spec != Encoding.BECH32M:
            raise ValueError("The extended key is not a Bech32m string.")
        payload = convertbits(data, 5, 8, False)
        if payload is None:
            raise ValueError("The padding is invalid.")
        payload = bytes(payload)
        if hrp not in SECRET_HRPS + PUBLIC_HRPS:
            raise ValueError("The HRP is unknown.")
        if len(payload) < 50:
            raise ValueError("The extended key is too short.")
        if payload[0] != VERSION:
            raise ValueError("The version is unknown.")
        key = cls(
            hrp=hrp,
            alg_id=int.from_bytes(payload[1:5], "big"),
            depth=payload[5],
            parent_fingerprint=payload[6:10],
            child_number=int.from_bytes(payload[10:18], "big"),
            chain_code=payload[18:50],
            key_data=payload[50:],
        )
        if key.alg_id != alg_id:
            raise ValueError("The alg_id is unknown.")
        has_chain_code = any(key.chain_code)
        unhardened_support = is_valid_public is not None
        if hrp in PUBLIC_HRPS:
            if is_valid_public is None:
                raise ValueError("The profile has no extended public key.")
            if not has_chain_code:
                raise ValueError("An extended public key must have a chain code.")
            if not is_valid_public(key.key_data):
                raise ValueError("The public key is invalid.")
        else:
            if has_chain_code and not unhardened_support:
                raise ValueError("The extended secret key must not have a chain code.")
            if not is_valid_secret(key.key_data):
                raise ValueError("The secret key is invalid.")
        return key


def _check_extended_key(
    profile: Profile, key: ExtendedKey, hrps: tuple[str, ...], has_chain_code: bool
) -> None:
    if key.alg_id != profile.alg_id:
        raise ValueError("The alg_id does not match the profile.")
    if key.hrp not in hrps:
        raise ValueError(f"The HRP must be one of {hrps}.")
    if any(key.chain_code) != has_chain_code:
        raise ValueError(
            f"The key must have {'a' if has_chain_code else 'no'} chain code."
        )


@dataclass(frozen=True)
class ExtendedPublicKey:
    profile: UnhardenedProfile
    extended_key: ExtendedKey

    def __post_init__(self):
        _check_extended_key(self.profile, self.extended_key, PUBLIC_HRPS, True)

    def derive_public_child(self, i: int) -> Self:
        pk_par = self.extended_key.key_data
        pk_i, cc_i = ckdpub(self.profile, pk_par, self.extended_key.chain_code, i)
        key_identifier = self.profile.public_key_identifier(pk_par)
        child = self.extended_key._child(i, key_identifier, pk_i, cc_i)
        return type(self)(self.profile, child)

    def encode(self) -> str:
        return self.extended_key.encode()

    @classmethod
    def decode(cls, s: str, profile: UnhardenedProfile) -> Self:
        """Raise ValueError if a decoding rule rejects the key or it is secret."""
        extended_key = ExtendedKey.decode(
            s,
            profile.alg_id,
            lambda sk: False,
            lambda pk: profile.deserialize_public_key(pk) is not None,
        )
        return cls(profile, extended_key)


@dataclass(frozen=True)
class ExtendedPrivateKey:
    """An extended secret key with a chain code."""

    profile: UnhardenedProfile
    extended_key: ExtendedKey

    def __post_init__(self):
        _check_extended_key(self.profile, self.extended_key, SECRET_HRPS, True)

    def derive_child(self, i: int) -> Self:
        """Derive an unhardened child."""
        sk_par = self.extended_key.key_data
        sk_i, cc_i = ckdpriv(self.profile, sk_par, self.extended_key.chain_code, i)
        # The public key identifier, so that derive_public_child gives the same one.
        pk_par = self.profile.public_key(sk_par)
        key_identifier = self.profile.public_key_identifier(pk_par)
        child = self.extended_key._child(i, key_identifier, sk_i, cc_i)
        return type(self)(self.profile, child)

    def to_extended_public_key(self) -> ExtendedPublicKey:
        key = replace(
            self.extended_key,
            hrp=self.extended_key.hrp.replace("sk", "pk"),
            key_data=self.profile.public_key(self.extended_key.key_data),
        )
        return ExtendedPublicKey(self.profile, key)

    def encode(self) -> str:
        return self.extended_key.encode()

    @classmethod
    def decode(cls, s: str, profile: UnhardenedProfile) -> Self:
        """Raise ValueError if a decoding rule rejects the key, it is public or it
        has no chain code."""
        extended_key = ExtendedKey.decode(
            s,
            profile.alg_id,
            lambda sk: profile.deserialize_secret_key(sk) is not None,
            lambda pk: False,
        )
        return cls(profile, extended_key)


@dataclass(frozen=True)
class ExtendedSymmetricKey:
    """An extended secret key derived by symmetric key derivation, which has no
    chain code."""

    profile: Profile
    extended_key: ExtendedKey

    def __post_init__(self):
        _check_extended_key(self.profile, self.extended_key, SECRET_HRPS, False)

    def derive_child(self, i: int) -> Self:
        """Derive a hardened child."""
        sk_par = self.extended_key.key_data
        sk_i = symmetric_key_derivation(self.profile, sk_par, i)
        # TODO: should we restrict to only using the secret key identifier?
        try:
            key_identifier = self.profile.secret_key_identifier(sk_par)
        except NotImplementedError:
            pk_par = self.profile.public_key(sk_par)
            key_identifier = self.profile.public_key_identifier(pk_par)
        # pass in 32 0 bytes for the chain code
        child = self.extended_key._child(i, key_identifier, sk_i, bytes(32))
        return type(self)(self.profile, child)

    def to_extended_private_key(self) -> ExtendedPrivateKey:
        """Raise ValueError if the profile has no unhardened support."""
        if not isinstance(self.profile, UnhardenedProfile):
            raise ValueError("The profile has no unhardened support.")
        cc = chain_code(self.profile, self.extended_key.key_data)
        return ExtendedPrivateKey(
            self.profile, replace(self.extended_key, chain_code=cc)
        )

    def encode(self) -> str:
        return self.extended_key.encode()

    @classmethod
    def decode(cls, s: str, profile: Profile) -> Self:
        """Raise ValueError if a decoding rule rejects the key, it is public or it
        has a chain code."""
        extended_key = ExtendedKey.decode(
            s,
            profile.alg_id,
            lambda sk: profile.deserialize_secret_key(sk) is not None,
        )
        return cls(profile, extended_key)
