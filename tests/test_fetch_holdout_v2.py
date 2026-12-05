"""scripts/fetch_holdout_v2.py refuses tampered, unpinned or unsafe inputs (ADR-0017). Offline."""

import hashlib
import importlib.util
from pathlib import Path
from types import ModuleType

import pytest
import yaml

SCRIPT = Path(__file__).parent.parent / "scripts" / "fetch_holdout_v2.py"


def _load(v2: Path) -> ModuleType:
    spec = importlib.util.spec_from_file_location("fetch_holdout_v2", SCRIPT)
    assert spec is not None
    assert spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    mod.V2 = v2
    return mod


def _item(tmp: Path, *, commit: str = "a" * 40, path: str = "x.go", sha: str | None = None) -> Path:
    d = tmp / "item"
    d.mkdir()
    doc = {"schema_version": 1, "item": "item", "repo": "o/r", "commit": commit, "license": "MIT",
           "files": [{"path": path, "sha256": sha}]}  # fmt: skip
    (d / "sources.yaml").write_text("# header\n" + yaml.safe_dump(doc), encoding="utf-8")
    return d


def test_matching_file_is_accepted_without_network(tmp_path: Path) -> None:
    d = _item(tmp_path, sha=hashlib.sha256(b"package x\n").hexdigest())
    (d / "x.go").write_bytes(b"package x\n")
    assert _load(tmp_path).fetch() == 0


def test_tampered_file_is_refused(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    d = _item(tmp_path, sha=hashlib.sha256(b"package x\n").hexdigest())
    (d / "x.go").write_bytes(b"package x // tampered\n")
    assert _load(tmp_path).fetch() == 1
    assert "MISMATCH item/x.go" in capsys.readouterr().out


def test_missing_pin_is_refused_unless_pinning(tmp_path: Path) -> None:
    d = _item(tmp_path, sha=None)
    (d / "x.go").write_bytes(b"package x\n")
    mod = _load(tmp_path)
    with pytest.raises(SystemExit, match="no SHA-256 pinned"):
        mod.fetch()
    assert mod.fetch(pin=True) == 0
    pinned = yaml.safe_load((d / "sources.yaml").read_text(encoding="utf-8"))
    assert pinned["files"][0]["sha256"] == hashlib.sha256(b"package x\n").hexdigest()


@pytest.mark.parametrize(
    ("kwargs", "message"),
    [({"commit": "main"}, "not pinned"), ({"path": "../escape.go"}, "unsafe path"),
     ({"path": "/etc/passwd"}, "unsafe path")],
)  # fmt: skip
def test_unpinned_commit_and_unsafe_paths_are_refused(
    tmp_path: Path, kwargs: dict[str, str], message: str
) -> None:
    _item(tmp_path, sha="0" * 64, **kwargs)
    with pytest.raises(SystemExit, match=message):
        _load(tmp_path).fetch()


def test_files_outside_the_manifest_are_removed(tmp_path: Path) -> None:
    d = _item(tmp_path, sha=hashlib.sha256(b"package x\n").hexdigest())
    (d / "x.go").write_bytes(b"package x\n")
    (d / ".ruff_cache").mkdir()
    (d / ".ruff_cache" / "CACHEDIR.TAG").write_text("cache", encoding="utf-8")
    (d / "labels.yaml").write_text("kept", encoding="utf-8")
    assert _load(tmp_path).fetch() == 0
    assert sorted(p.name for p in d.rglob("*")) == ["labels.yaml", "sources.yaml", "x.go"]
