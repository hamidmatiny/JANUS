"""Risk model, migration map, asset file and graph: load-time validation and behaviour."""

import copy
from pathlib import Path
from typing import Any

import pytest
import yaml
from hypothesis import given, settings
from hypothesis import strategies as st

from janus.core.models import AssetKind, Exposure, Primitive
from janus.core.rules import load_ruleset
from janus.risk.assets import AssetsFile, load_assets, resolve
from janus.risk.config import RiskConfigError, RiskModel, default_path, load_risk_model
from janus.risk.graph import Edge, build_graph, node_link, rollup
from janus.risk.migration import MigrationMap, default_migration_map, load_migration_map
from janus.risk.migration import default_path as mm_path

BASE: dict[str, Any] = yaml.safe_load(default_path().read_text(encoding="utf-8"))
MM: dict[str, Any] = yaml.safe_load(mm_path().read_text(encoding="utf-8"))
MODEL = load_risk_model()


def _model(**patch: Any) -> dict[str, Any]:
    data = copy.deepcopy(BASE)
    for dotted, value in patch.items():
        node = data
        *parents, leaf = dotted.split("__")
        for p in parents:
            node = node[p]
        if value is ...:
            del node[leaf]
        else:
            node[leaf] = value
    return data


# ------------------------------------------------------------------ risk model


def test_bundled_risk_model_is_valid() -> None:
    assert MODEL.weights.risk == 0.4
    assert MODEL.years_to_crqc == 10


@pytest.mark.parametrize(
    ("patch", "message"),
    [
        ({"weights__risk": 0.5}, "weights must sum to 1"),
        ({"weights__risk": -0.1, "weights__exposure": 0.7}, "greater than or equal to 0"),
        ({"risk_class__HYBRID": ...}, "risk_class is missing"),
        ({"exposure__offline": 1.5}, "values must be in"),
        ({"risk_class__QUANTUM_WEAKENED": 0.9}, "non-increasing in severity"),
        ({"exposure__offline": 0.9}, "network_facing >= internal >= offline"),
        ({"migration_years__tls_endpoint": ...}, "migration_years is missing"),
        ({"deadlines__high_impact": "2032-01-01"}, "must not be later"),
        ({"schema_version": 2}, "Input should be 1"),
    ],
)
def test_invalid_risk_models_rejected(patch: dict[str, Any], message: str) -> None:
    with pytest.raises(ValueError, match=message):
        RiskModel.model_validate(_model(**patch))


@settings(max_examples=200, deadline=None)
@given(st.lists(st.floats(min_value=0.0, max_value=1.0), min_size=4, max_size=4))
def test_weights_must_sum_to_one(ws: list[float]) -> None:
    data = _model(weights={"risk": ws[0], "exposure": ws[1], "hndl": ws[2], "deadline": ws[3]})
    if abs(sum(ws) - 1.0) <= 1e-9:
        RiskModel.model_validate(data)
    else:
        with pytest.raises(ValueError, match="weights must sum to 1"):
            RiskModel.model_validate(data)


def test_load_errors_are_wrapped(tmp_path: Path) -> None:
    with pytest.raises(RiskConfigError, match="cannot read"):
        load_risk_model(tmp_path / "missing.yaml")
    bad = tmp_path / "bad.yaml"
    bad.write_text(yaml.safe_dump(_model(weights__deadline=0.5)), encoding="utf-8")
    with pytest.raises(RiskConfigError, match="weights must sum to 1"):
        load_risk_model(bad)


# ------------------------------------------------------------------ migration map


@pytest.mark.parametrize(
    ("rule_id", "usage", "kind", "replacement", "transition_has"),
    [
        ("rsa", Primitive.SIGNATURE, AssetKind.SOURCE_CODE, "ML-DSA-87", "Composite"),
        ("ecdh", Primitive.KEY_AGREE, AssetKind.CONFIG, "ML-KEM-1024", "X25519MLKEM768"),
        ("ecdsa", Primitive.SIGNATURE, AssetKind.EMBEDDED_FIRMWARE, "LMS or XMSS", "LMS"),
        ("ecdsa", Primitive.SIGNATURE, AssetKind.SERVICE_BINARY, "ML-DSA-87", "Composite"),
        ("sha1", Primitive.MAC, AssetKind.SOURCE_CODE, "HMAC-SHA-384", "HMAC"),
        ("sha1", Primitive.HASH, AssetKind.SOURCE_CODE, "SHA-384", "digest"),
        ("aes", Primitive.BLOCK_CIPHER, AssetKind.CONFIG, "AES-256", "256-bit"),
        ("x25519mlkem768", Primitive.KEY_AGREE, AssetKind.CONFIG, "ML-KEM-1024", "hybrid"),
        (None, Primitive.UNKNOWN, AssetKind.DEPENDENCY, "Manual review", "re-run"),
    ],
)
def test_recommendations(
    rule_id: str | None, usage: Primitive, kind: AssetKind, replacement: str, transition_has: str
) -> None:
    rec = default_migration_map().recommend(rule_id, usage, kind)
    assert rec.replacement.startswith(replacement)
    assert transition_has in rec.transition
    assert len(rec.source) >= 10


def _mm(entries: list[dict[str, Any]]) -> dict[str, Any]:
    return {**MM, "entries": entries}


@pytest.mark.parametrize(
    ("entries", "message"),
    [
        ([e for e in MM["entries"] if e["match"].get("rule_id") != "aes"], "covers rule 'aes'"),
        ([{**MM["entries"][0], "match": {"rule_id": "nope"}}, MM["entries"][-1]], "unknown rule"),
        (MM["entries"][:-1], "last entry must be a catch-all"),
        ([MM["entries"][-1], *MM["entries"]], "only the last entry"),
        ([{**MM["entries"][0], "effort": "huge"}, MM["entries"][-1]], "Input should be"),
    ],
)
def test_invalid_migration_maps_rejected(entries: list[dict[str, Any]], message: str) -> None:
    with pytest.raises(ValueError, match=message):
        MigrationMap.model_validate(_mm(entries)).validate_against(load_ruleset())


def test_migration_map_load_wraps_errors(tmp_path: Path) -> None:
    bad = tmp_path / "mm.yaml"
    bad.write_text(yaml.safe_dump(_mm(MM["entries"][:-1])), encoding="utf-8")
    with pytest.raises(RiskConfigError, match="catch-all"):
        load_migration_map(bad)


@pytest.mark.parametrize(
    ("rule_id", "family"),
    [("rsa", "ML-DSA-87"), ("ecdh", "ML-KEM-1024"), ("ecdsa", "ML-DSA-87"),
     ("aes", "AES-256"), ("sha1", "SHA-384"), ("3des", "AES-256")],
)  # fmt: skip
def test_plan_and_classification_hints_agree(rule_id: str, family: str) -> None:
    """ADR-0011: the classification hint and the plan name the same CNSA 2.0 family."""
    rule = load_ruleset().get(rule_id)
    rec = default_migration_map().recommend(rule_id, rule.primitive, AssetKind.SOURCE_CODE)
    assert family in (rule.replacement or "")
    assert family in rec.replacement


# ------------------------------------------------------------------ asset file


def test_resolve_with_and_without_asset_file(tmp_path: Path) -> None:
    f = tmp_path / "janus-assets.yaml"
    f.write_text(
        yaml.safe_dump(
            {
                "schema_version": 1,
                "defaults": {"shelf_life_years": 15},
                "assets": [
                    {
                        "name": "edge",
                        "paths": ["infra/*"],
                        "exposure": "network_facing",
                        "high_impact": True,
                        "migration_years": 3,
                    },
                    {"name": "fw", "paths": ["images/*.bin"], "exposure": "offline"},
                ],
            }
        ),
        encoding="utf-8",
    )
    assets = load_assets(f)
    edge = resolve("infra/nginx/api.conf", AssetKind.CONFIG, "x (config)", assets, MODEL)
    assert (edge.name, edge.exposure, edge.high_impact, edge.migration_years) == (
        "edge", Exposure.NETWORK_FACING, True, 3,
    )  # fmt: skip
    assert edge.shelf_life_years == 15
    assert edge.defaults_used == ("shelf_life_years",)
    fw = resolve("images/r.bin!/rootfs/etc/ssh/sshd_config", AssetKind.EMBEDDED_FIRMWARE, "x",
                 assets, MODEL)  # fmt: skip
    assert (fw.name, fw.exposure, fw.migration_years) == ("fw", Exposure.OFFLINE, 5.0)
    none = resolve("src/a.py", AssetKind.SOURCE_CODE, "repo (source_code)", AssetsFile(
        schema_version=1), MODEL)  # fmt: skip
    assert none.name == "repo (source_code)"
    assert set(none.defaults_used) == {"asset", "exposure", "shelf_life_years", "high_impact"}
    assert (none.exposure, none.shelf_life_years, none.migration_years) == (
        Exposure.INTERNAL, 10.0, 1.0,
    )  # fmt: skip


def test_invalid_asset_file(tmp_path: Path) -> None:
    f = tmp_path / "a.yaml"
    f.write_text("schema_version: 1\nassets: [{name: x, paths: []}]\n", encoding="utf-8")
    with pytest.raises(RiskConfigError, match="invalid assets file"):
        load_assets(f)
    assert load_assets(None).assets == []


# ------------------------------------------------------------------ graph


def test_graph_rollup_and_stable_export() -> None:
    edges = [
        Edge("api", "b.py", "RSA", "f2", 80.0, "i1"),
        Edge("api", "a.py", "RSA", "f1", 79.0, "i1"),
        Edge("api", "a.py", "MD5", "f3", 70.0, "i2"),
        Edge("api", "bin", "libcrypto.so.3", "f4", None, None),
        Edge("db", "c.py", "AES", "f5", None, None),
    ]
    g = build_graph(edges)
    roll = {r.asset: r for r in rollup(g)}
    assert (roll["api"].files, roll["api"].findings, roll["api"].items) == (3, 4, 2)
    assert roll["api"].max_priority == 80.0
    assert roll["db"].max_priority is None
    assert node_link(g) == node_link(build_graph(list(reversed(edges))))
