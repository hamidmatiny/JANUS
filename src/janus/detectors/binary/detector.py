"""ELF binary detector (ADR-0008).

Evidence kinds, never merged: ``linked-library`` (DT_NEEDED), ``imported-api`` (undefined
dynamic symbol), ``static-symbol`` (defined symbol), ``constant`` (constant table) and
``string`` (library banner). Only ``imported-api`` counts as usage; ``constant``, ``string``
and ``static-symbol`` mean "an implementation is present".
"""

import re
from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import ClassVar

from janus.core.models import AssetKind, CryptoAsset, CryptoAssetType, Location, Primitive
from janus.detectors.base import Detector, Observation, PartialDetection
from janus.detectors.binary.elf import ElfInfo, ElfParseError, is_elf, parse_elf
from janus.detectors.binary.signatures import (
    LibraryCatalog,
    SignatureSet,
    load_library_catalog,
    load_signatures,
)
from janus.detectors.source.rules import BoundRule, SourceApiRules, load_source_rules

MAX_BINARY_BYTES = 256 * 1024 * 1024
EVIDENCE_KINDS = ("linked-library", "imported-api", "static-symbol", "constant", "string")
CONFIDENCE = {
    "linked-library": 1.0,
    "imported-api": 0.9,
    "static-symbol": 0.7,
    "string": 0.6,
    "constant": 0.5,
}
_DIGITS = re.compile(r"(?<!\d)(\d{3,5})(?!\d)")


def _props(kind: str, **extra: str) -> dict[str, str]:
    return {"evidence_kind": kind, **{k: v for k, v in extra.items() if v}}


class BinaryAnalyzer:
    """Byte-level analysis shared by the binary and firmware detectors."""

    def __init__(
        self,
        source_rules: SourceApiRules | None = None,
        catalog: LibraryCatalog | None = None,
        signatures: SignatureSet | None = None,
    ) -> None:
        self.rules = source_rules or load_source_rules()
        self.catalog = catalog or load_library_catalog()
        self.signatures = signatures or load_signatures()

    def observe(self, data: bytes, rel: str, *, parse: bool = True) -> list[Observation]:
        """Observations for one file's bytes. Raises PartialDetection if the ELF is malformed."""
        out: list[Observation] = []
        info: ElfInfo | None = None
        problem: str | None = None
        if parse and is_elf(data):
            try:
                info = parse_elf(data)
            except ElfParseError as exc:
                problem = f"malformed ELF, raw bytes scanned only: {exc}"
        libraries: set[str] = set()
        if info is not None:
            out += self._linked(info, rel, libraries)
        out += self._banners(data, rel, libraries)
        if info is not None:
            out += self._symbols(info.imported, "imported-api", rel, libraries)
            out += self._symbols(info.defined, "static-symbol", rel, libraries)
        out += self._constants(data, rel)
        if problem is not None:
            raise PartialDetection(problem, out)
        return out

    # ------------------------------------------------------------------ evidence kinds

    def _linked(self, info: ElfInfo, rel: str, libraries: set[str]) -> Iterator[Observation]:
        for soname in info.needed:
            lib = self.catalog.by_soname(soname)
            if lib is None:
                continue
            libraries.add(lib.id)
            yield Observation(
                crypto=CryptoAsset(
                    name=soname,
                    asset_type=CryptoAssetType.ALGORITHM,
                    library=lib.name,
                    properties=_props("linked-library", library_id=lib.id),
                ),
                location=Location(path=rel),
                evidence=f"DT_NEEDED {soname}",
                confidence=CONFIDENCE["linked-library"],
            )

    def _banners(self, data: bytes, rel: str, libraries: set[str]) -> Iterator[Observation]:
        for lib in self.catalog.libraries:
            hit = lib.banner(data)
            if hit is None:
                continue
            offset, version = hit
            libraries.add(lib.id)
            yield Observation(
                crypto=CryptoAsset(
                    name=lib.name,
                    library=lib.name,
                    library_version=version,
                    properties=_props("string", library_id=lib.id),
                ),
                location=Location(path=rel, byte_offset=offset),
                evidence=f"static {lib.name} banner" + (f" {version}" if version else ""),
                confidence=CONFIDENCE["string"],
            )

    def _symbols(
        self, names: Iterable[str], kind: str, rel: str, libraries: set[str]
    ) -> Iterator[Observation]:
        """API-name rules from source_apis.yaml (C) whose algorithm needs no call argument."""
        grouped: dict[tuple[str, int | None, str | None], list[str]] = {}
        meta: dict[tuple[str, int | None, str | None], tuple[BoundRule, Primitive]] = {}
        for symbol in names:
            hit = self.rules.match("c", symbol)
            if hit is None:
                continue
            bound, m = hit
            rule = bound.rule
            if bound.library is not None and bound.library not in libraries:
                continue  # e.g. a local function named MD5 in a binary without OpenSSL
            if rule.algorithm is not None:
                algo = rule.algorithm
            elif m is not None and m.groupdict().get("name"):
                algo = m.group("name")
            else:
                continue  # algorithm only known from call arguments: not recoverable
            key_size = self._callee_number(symbol, rule.key_size)
            key = (algo, key_size, None)
            grouped.setdefault(key, []).append(symbol)
            meta.setdefault(key, (bound, rule.primitive))
        for (algo, key_size, _), symbols in grouped.items():
            bound, primitive = meta[(algo, key_size, None)]
            yield Observation(
                crypto=CryptoAsset(
                    name=algo,
                    primitive=primitive,
                    key_size=key_size,
                    library=bound.library,
                    properties=_props(kind, symbols=",".join(sorted(symbols)[:8])),
                ),
                location=Location(path=rel),
                evidence=f"{kind} {', '.join(sorted(symbols)[:4])}",
                confidence=CONFIDENCE[kind],
            )

    @staticmethod
    def _callee_number(symbol: str, specs: Iterable[object]) -> int | None:
        if not any(getattr(spec, "callee", False) for spec in specs):
            return None
        m = _DIGITS.search(symbol)
        return int(m.group(1)) if m else None

    def _constants(self, data: bytes, rel: str) -> Iterator[Observation]:
        by_algo: dict[str, list[tuple[str, int]]] = {}
        for sig, offset in self.signatures.scan(data):
            by_algo.setdefault(sig.algorithm, []).append((sig.id, offset))
        for algo, hits in by_algo.items():
            ids = ",".join(sorted(i for i, _ in hits))
            offset = min(o for _, o in hits)
            yield Observation(
                crypto=CryptoAsset(name=algo, properties=_props("constant", signatures=ids)),
                location=Location(path=rel, byte_offset=offset),
                evidence=f"constant table ({ids}) at offset {offset:#x}: implementation present",
                confidence=CONFIDENCE["constant"],
            )


class BinaryDetector(Detector):
    name: ClassVar[str] = "binary"
    asset_kind: ClassVar[AssetKind] = AssetKind.SERVICE_BINARY

    def __init__(
        self, analyzer: BinaryAnalyzer | None = None, max_bytes: int = MAX_BINARY_BYTES
    ) -> None:
        self.analyzer = analyzer or BinaryAnalyzer()
        self.max_bytes = max_bytes

    def accepts(self, path: Path) -> bool:
        if path.stat().st_size > self.max_bytes:
            return False
        with path.open("rb") as fh:
            return is_elf(fh.read(4))

    def detect(self, path: Path, rel: str) -> Iterable[Observation]:
        return self.analyzer.observe(path.read_bytes(), rel)
