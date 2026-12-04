"""Asset metadata (``janus-assets.yaml``) and finding -> asset resolution (ADR-0010).

    schema_version: 1
    defaults: {exposure: internal, shelf_life_years: 10, high_impact: false}   # optional
    assets:
      - name: payments-api
        paths: ["services/payments/*", "infra/nginx/api.conf"]   # fnmatch; '*' crosses '/'
        exposure: network_facing
        shelf_life_years: 25
        high_impact: true
        migration_years: 2          # optional override of the per-kind default (Y)

A finding belongs to the first asset whose glob matches its path (for firmware findings, the
image path before ``!/``). Unmatched findings get the model defaults and are flagged.
"""

from dataclasses import dataclass
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, PositiveFloat

from janus.core.models import AssetKind, Exposure
from janus.risk.config import RiskConfigError, RiskModel

INNER_SEP = "!/"


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class AssetDefaults(_Strict):
    exposure: Exposure | None = None
    shelf_life_years: float | None = Field(default=None, ge=0)
    high_impact: bool | None = None


class AssetSpec(_Strict):
    name: str = Field(min_length=1)
    paths: list[str] = Field(min_length=1)
    exposure: Exposure | None = None
    shelf_life_years: float | None = Field(default=None, ge=0)
    high_impact: bool | None = None
    migration_years: PositiveFloat | None = None


class AssetsFile(_Strict):
    schema_version: Literal[1]
    defaults: AssetDefaults = AssetDefaults()
    assets: list[AssetSpec] = Field(default_factory=list)


def load_assets(path: Path | None) -> AssetsFile:
    if path is None:
        return AssetsFile(schema_version=1)
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
        return AssetsFile.model_validate(raw)
    except (OSError, yaml.YAMLError, ValueError) as exc:
        raise RiskConfigError(f"invalid assets file {path}: {exc}") from exc


@dataclass(frozen=True, slots=True)
class ResolvedAsset:
    name: str
    kind: AssetKind
    exposure: Exposure
    shelf_life_years: float
    high_impact: bool
    migration_years: float
    defaults_used: tuple[str, ...]  # which fields fell back to defaults


def resolve(
    path: str, kind: AssetKind, fallback_name: str, assets: AssetsFile, model: RiskModel
) -> ResolvedAsset:
    """Metadata for a finding at ``path`` whose scan asset kind is ``kind``."""
    outer = path.split(INNER_SEP, 1)[0]
    spec = next((a for a in assets.assets if any(fnmatchcase(outer, g) for g in a.paths)), None)
    used: list[str] = []
    d = assets.defaults

    def pick[T](value: T | None, default: T | None, model_default: T, field: str) -> T:
        if value is not None:
            return value
        used.append(field)
        return default if default is not None else model_default

    if spec is None:
        used.append("asset")
    exposure = pick(spec.exposure if spec else None, d.exposure, model.default_exposure, "exposure")
    shelf = pick(
        spec.shelf_life_years if spec else None,
        d.shelf_life_years,
        model.default_shelf_life_years,
        "shelf_life_years",
    )
    high = pick(spec.high_impact if spec else None, d.high_impact, False, "high_impact")
    migration = (
        spec.migration_years
        if spec is not None and spec.migration_years is not None
        else model.migration_years[kind]
    )
    return ResolvedAsset(
        name=spec.name if spec is not None else fallback_name,
        kind=kind,
        exposure=exposure,
        shelf_life_years=shelf,
        high_impact=high,
        migration_years=migration,
        defaults_used=tuple(used),
    )
