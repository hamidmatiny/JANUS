"""Risk-model parameters (ADR-0010): loaded from YAML and validated before use."""

from datetime import date
from functools import cache
from importlib import resources
from itertools import pairwise
from pathlib import Path
from typing import Literal, Self

import yaml
from pydantic import BaseModel, ConfigDict, Field, PositiveFloat, model_validator

from janus.core.models import AssetKind, Exposure, QuantumRisk

WEIGHT_TOLERANCE = 1e-9
# Severity order (most severe first): R must be non-increasing along it (ADR-0010).
SEVERITY_ORDER: tuple[QuantumRisk, ...] = (
    QuantumRisk.BROKEN_CLASSICAL,
    QuantumRisk.QUANTUM_VULNERABLE,
    QuantumRisk.UNKNOWN,
    QuantumRisk.QUANTUM_WEAKENED,
    QuantumRisk.HYBRID,
    QuantumRisk.PQC_SAFE,
)


class RiskConfigError(ValueError):
    """The risk-model file is malformed or violates an invariant."""


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Weights(_Strict):
    risk: float = Field(ge=0, le=1)  # w_r
    exposure: float = Field(ge=0, le=1)  # w_e
    hndl: float = Field(ge=0, le=1)  # w_h
    deadline: float = Field(ge=0, le=1)  # w_d

    @model_validator(mode="after")
    def _sum_to_one(self) -> Self:
        total = self.risk + self.exposure + self.hndl + self.deadline
        if abs(total - 1.0) > WEIGHT_TOLERANCE:
            raise ValueError(f"weights must sum to 1, got {total!r}")
        return self


class Deadlines(_Strict):
    high_impact: date
    default: date

    @model_validator(mode="after")
    def _order(self) -> Self:
        if self.high_impact > self.default:
            raise ValueError("the high-impact deadline must not be later than the default one")
        return self


class RiskModel(_Strict):
    schema_version: Literal[1]
    version: str = Field(pattern=r"^\d{4}\.\d{2}\.\d+$")
    risk_class: dict[QuantumRisk, float]
    exposure: dict[Exposure, float]
    migration_years: dict[AssetKind, PositiveFloat]
    default_shelf_life_years: float = Field(ge=0)
    default_exposure: Exposure
    years_to_crqc: float = Field(ge=0)
    deadlines: Deadlines
    deadline_horizon_months: PositiveFloat
    weights: Weights

    @model_validator(mode="after")
    def _tables(self) -> Self:
        for label, table, members in (
            ("risk_class", self.risk_class, list(QuantumRisk)),
            ("exposure", self.exposure, list(Exposure)),
            ("migration_years", self.migration_years, list(AssetKind)),
        ):
            missing = [m.value for m in members if m not in table]
            if missing:
                raise ValueError(f"{label} is missing {missing}")
        for label, values in (("risk_class", self.risk_class), ("exposure", self.exposure)):
            bad = {k.value: v for k, v in values.items() if not 0.0 <= v <= 1.0}
            if bad:
                raise ValueError(f"{label} values must be in [0, 1]: {bad}")
        r = [self.risk_class[c] for c in SEVERITY_ORDER]
        if any(a < b for a, b in pairwise(r)):
            raise ValueError(f"risk_class must be non-increasing in severity order {r}")
        e = [
            self.exposure[x] for x in (Exposure.NETWORK_FACING, Exposure.INTERNAL, Exposure.OFFLINE)
        ]
        if any(a < b for a, b in pairwise(e)):
            raise ValueError(
                "exposure must be non-increasing: network_facing >= internal >= offline"
            )
        return self


def default_path() -> Path:
    return Path(str(resources.files("janus.rules").joinpath("risk_model.yaml")))


def load_risk_model(path: Path | None = None) -> RiskModel:
    """Load and validate a risk-model file (the bundled one by default)."""
    target = path or default_path()
    try:
        raw = yaml.safe_load(target.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise RiskConfigError(f"cannot read risk model {target}: {exc}") from exc
    try:
        return RiskModel.model_validate(raw)
    except ValueError as exc:
        raise RiskConfigError(f"invalid risk model {target}: {exc}") from exc


@cache
def default_risk_model() -> RiskModel:
    return load_risk_model()
