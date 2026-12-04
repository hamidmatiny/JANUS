"""Constant-table signatures and crypto-library catalog for binaries (ADR-0008)."""

import re
from dataclasses import dataclass
from functools import cache
from importlib import resources
from typing import Literal, Self

import yaml
from pydantic import BaseModel, ConfigDict, Field, PrivateAttr, model_validator

MIN_PATTERN_BYTES = 16


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Signature(_Strict):
    id: str = Field(pattern=r"^[a-z0-9][a-z0-9\-]*$")
    algorithm: str = Field(min_length=1)
    word_bits: Literal[8, 32, 64] | None = None
    values: list[int] = Field(default_factory=list)
    ascii: str | None = None
    reversible: bool = False
    source: str = Field(min_length=10)

    _patterns: tuple[bytes, ...] = PrivateAttr(default=())

    @model_validator(mode="after")
    def _compile(self) -> Self:
        if (self.ascii is None) == (not self.values):
            raise ValueError(f"{self.id}: set exactly one of `values` or `ascii`")
        if self.ascii is not None:
            patterns = {self.ascii.encode("ascii")}
        else:
            if self.word_bits is None:
                raise ValueError(f"{self.id}: `values` needs `word_bits`")
            width = self.word_bits // 8
            limit = 1 << self.word_bits
            if any(not 0 <= v < limit for v in self.values):
                raise ValueError(f"{self.id}: value out of range for {self.word_bits}-bit words")
            orders = [self.values, self.values[::-1]] if self.reversible else [self.values]
            endians: tuple[Literal["little", "big"], ...] = (
                ("big",) if width == 1 else ("little", "big")
            )
            patterns = {
                b"".join(v.to_bytes(width, endian) for v in seq)
                for seq in orders
                for endian in endians
            }
        if any(len(p) < MIN_PATTERN_BYTES for p in patterns):
            raise ValueError(f"{self.id}: patterns must be >= {MIN_PATTERN_BYTES} bytes")
        self._patterns = tuple(sorted(patterns))
        return self

    @property
    def patterns(self) -> tuple[bytes, ...]:
        return self._patterns


class SignatureSet(_Strict):
    schema_version: Literal[1]
    version: str
    signatures: list[Signature] = Field(min_length=1)

    @model_validator(mode="after")
    def _unique(self) -> Self:
        ids = [s.id for s in self.signatures]
        if len(ids) != len(set(ids)):
            raise ValueError("duplicate signature id")
        return self

    def scan(self, data: bytes) -> list[tuple[Signature, int]]:
        """(signature, first offset) for every signature present in ``data``."""
        hits: list[tuple[Signature, int]] = []
        for sig in self.signatures:
            offsets = [o for o in (data.find(p) for p in sig.patterns) if o >= 0]
            if offsets:
                hits.append((sig, min(offsets)))
        return hits


class CryptoLibrary(_Strict):
    id: str = Field(pattern=r"^[a-z0-9][a-z0-9\-]*$")
    name: str = Field(min_length=1)
    sonames: list[str] = Field(default_factory=list)
    banners: list[str] = Field(default_factory=list)
    source: str = Field(min_length=10)

    _sonames: tuple[re.Pattern[str], ...] = PrivateAttr(default=())
    _banners: tuple[re.Pattern[bytes], ...] = PrivateAttr(default=())

    @model_validator(mode="after")
    def _compile(self) -> Self:
        self._sonames = tuple(re.compile(s) for s in self.sonames)
        self._banners = tuple(re.compile(b.encode()) for b in self.banners)
        return self

    def matches_soname(self, soname: str) -> bool:
        return any(rx.search(soname) for rx in self._sonames)

    def banner(self, data: bytes) -> tuple[int, str | None] | None:
        """(offset, version) of the first banner in ``data``, if any."""
        for rx in self._banners:
            m = rx.search(data)
            if m:
                version = m.group(1).decode("ascii", "replace") if rx.groups else None
                return m.start(), version
        return None


class LibraryCatalog(_Strict):
    schema_version: Literal[1]
    version: str
    libraries: list[CryptoLibrary] = Field(min_length=1)

    def by_soname(self, soname: str) -> CryptoLibrary | None:
        return next((lib for lib in self.libraries if lib.matches_soname(soname)), None)


def _load(name: str) -> object:
    return yaml.safe_load(resources.files("janus.rules").joinpath(name).read_text("utf-8"))


@cache
def load_signatures() -> SignatureSet:
    return SignatureSet.model_validate(_load("binary_constants.yaml"))


@cache
def load_library_catalog() -> LibraryCatalog:
    return LibraryCatalog.model_validate(_load("binary_libraries.yaml"))


@dataclass(frozen=True, slots=True)
class ConstantHit:
    algorithm: str
    signature_ids: tuple[str, ...]
    offset: int
