"""Algorithm Profiles."""

from abc import ABC, abstractmethod


class HardenedProfile(ABC):
    """Key derivation for one parameter set of one signature algorithm.

    Every profile must override at least one of `secret_key_identifier` and
    `public_key_identifier`.
    """

    alg_id: int
    n_key: int
    len_sk: int
    len_pk: int

    @abstractmethod
    def to_key(self, I: bytes) -> bytes: ...

    @abstractmethod
    def public_key(self, sk: bytes) -> bytes: ...

    def secret_key_identifier(self, sk: bytes) -> bytes:
        raise NotImplementedError

    def public_key_identifier(self, pk: bytes) -> bytes:
        raise NotImplementedError


class UnhardenedProfile(HardenedProfile):
    """A profile with unhardened support."""

    n_tweak: int

    @abstractmethod
    def tweak_secret(self, sk_par: bytes, I: bytes) -> bytes: ...

    @abstractmethod
    def tweak_public(self, pk_par: bytes, I: bytes) -> bytes:
        """Must equal `public_key(tweak_secret(sk_par, I))` for the `sk_par` of `pk_par`."""
