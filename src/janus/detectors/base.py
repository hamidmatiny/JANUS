"""Detector contract (ADR-0005). Detectors observe; they never classify."""

from abc import ABC, abstractmethod
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import ClassVar

from janus.core.models import AssetKind, CryptoAsset, Location

MAX_TEXT_BYTES = 5 * 1024 * 1024
EVIDENCE_MAX = 200


@dataclass(frozen=True, slots=True)
class Observation:
    """What a detector saw and where. Classification happens later, in the engine."""

    crypto: CryptoAsset
    location: Location
    evidence: str | None = None
    confidence: float = 1.0
    # True: a crypto API was seen but its algorithm is not statically known (ADR-0022)
    unresolved: bool = False


class PartialDetection(Exception):  # noqa: N818 - it is a result carrier, not only an error
    """Raised when a detector could only partly analyse a file.

    The engine records ``message`` as a ScanError *and* keeps ``observations`` (e.g. an ELF
    whose headers are malformed still gets its raw bytes scanned for constants).
    """

    def __init__(self, message: str, observations: list[Observation]) -> None:
        super().__init__(message)
        self.observations = observations


class Detector(ABC):
    """Base class for every detector."""

    name: ClassVar[str]
    asset_kind: ClassVar[AssetKind]

    @abstractmethod
    def accepts(self, path: Path) -> bool:
        """Cheap check (name / extension / size) whether ``detect`` should run on ``path``."""

    @abstractmethod
    def detect(self, path: Path, rel: str) -> Iterable[Observation]:
        """Yield observations for ``path``; ``rel`` is the path relative to the scan root."""


def read_text(path: Path, limit: int = MAX_TEXT_BYTES) -> str | None:
    """Read a text file up to ``limit`` bytes; ``None`` if too large or not decodable."""
    if path.stat().st_size > limit:
        return None
    data = path.read_bytes()
    if b"\x00" in data[:8192]:
        return None
    return data.decode("utf-8", errors="replace")


def evidence(line: str) -> str:
    """Normalise a source/config line for use as evidence."""
    text = " ".join(line.strip().split())
    return text if len(text) <= EVIDENCE_MAX else text[: EVIDENCE_MAX - 1] + "…"


def line_of(text: str, offset: int) -> int:
    """1-based line number of a character offset."""
    return text.count("\n", 0, offset) + 1
