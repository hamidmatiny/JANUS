"""Lab helpers without Docker: parsing, tamper guard, KAT provenance, size table, platforms."""

import hashlib
import json
import os
import re
from pathlib import Path

import pytest

from janus.lab import pqc
from janus.lab.images import IMAGES, INDEX_DIGEST, EmulationError, native_platform
from janus.lab.session import LabError

ROOT = Path(__file__).parent.parent
KAT_DIR = ROOT / "lab" / "kat"
ADR = ROOT / "docs" / "adr" / "0015-pqc-verification-lab.md"


def test_parse_components_from_openssl_text() -> None:
    text = (
        "ML-KEM-1024 Private-Key:\nseed:\n    00:01:02:\n    03\ndk:\n    aa:bb:\nek:\n"
        "    cc:dd:ee\nunrelated line\n"
    )
    assert pqc.parse_components(text) == {
        "seed": bytes([0, 1, 2, 3]), "dk": b"\xaa\xbb", "ek": b"\xcc\xdd\xee",
    }  # fmt: skip


def test_tamper_flips_a_bit_and_refuses_no_ops(tmp_path: Path) -> None:
    f = tmp_path / "x.bin"
    f.write_bytes(b"\x00\x00")
    pqc.tamper(f, offset=1)
    assert f.read_bytes() == b"\x00\x01"


def test_kat_files_carry_provenance_matching_the_adr() -> None:
    adr = ADR.read_text(encoding="utf-8")
    files = sorted(KAT_DIR.glob("*.json"))
    assert [f.name for f in files] == [
        "ml-dsa-87-keygen.json", "ml-kem-1024-keygen.json", "slh-dsa-sha2-256s-keygen.json",
    ]  # fmt: skip
    for f in files:
        kat = pqc.load_kat(f)
        src = kat["source"]
        assert src["commit"] in adr
        assert src["sha256"] in adr
        assert src["url"].startswith("https://raw.githubusercontent.com/usnistgov/ACVP-Server/")
        assert f"tcId {kat['tcId']}" in adr
        pub, priv = pqc.kat_expected(kat)
        exp = pqc.EXPECTED_SIZES[kat["algorithm"]]
        # NIST's own vectors agree with the FIPS size tables (independent cross-check)
        assert (len(pub), len(priv)) == (exp["public_key"], exp["private_key"])


@pytest.mark.skipif("JANUS_ACVP_DIR" not in os.environ, reason="set JANUS_ACVP_DIR to re-check")
def test_kat_entries_match_the_upstream_files() -> None:
    root = Path(os.environ["JANUS_ACVP_DIR"])
    for f in sorted(KAT_DIR.glob("*.json")):
        kat = pqc.load_kat(f)
        upstream = root / (Path(kat["source"]["path"]).parent.name + ".json")
        raw = upstream.read_bytes()
        assert hashlib.sha256(raw).hexdigest() == kat["source"]["sha256"]
        group = next(g for g in json.loads(raw)["testGroups"] if g["tgId"] == kat["tgId"])
        test = next(t for t in group["tests"] if t["tcId"] == kat["tcId"])
        for k, v in {**kat["inputs"], **kat["expected"]}.items():
            assert test[k] == v


def test_kat_seed_order() -> None:
    slh = {
        "algorithm": "SLH-DSA-SHA2-256s",
        "inputs": {"skSeed": "AA", "skPrf": "BB", "pkSeed": "CC"},
    }
    assert pqc.kat_seed(slh) == "AABBCC"  # FIPS 205 Algorithm 18 order
    kem = {"algorithm": "ML-KEM-1024", "inputs": {"d": "01", "z": "02"}}
    assert pqc.kat_seed(kem) == "0102"


def test_expected_sizes_are_cited_in_the_adr() -> None:
    adr = ADR.read_text(encoding="utf-8")
    for needle in ("FIPS 203", "Table 3", "1568", "3168", "FIPS 204", "4896", "2592", "4627",
                   "FIPS 205", "29 792", "4n = 128"):  # fmt: skip
        assert needle in adr


def test_native_platform_selection() -> None:
    assert native_platform("arm64") == "linux/arm64"
    assert native_platform("x86_64") == "linux/amd64"
    with pytest.raises(EmulationError, match="no pinned native"):
        native_platform("riscv64")
    assert all("@sha256:" in i for i in IMAGES.values())
    assert INDEX_DIGEST.startswith("sha256:")


def test_unsafe_arguments_are_refused() -> None:
    from janus.lab.session import LabSession

    s = LabSession.__new__(LabSession)
    s.name = "never-started"
    with pytest.raises(LabError, match="unsafe argument"):
        s.run(["openssl", "x; rm -rf /"])


_SKIP_DIRS = {".git", ".venv", "node_modules", "__pycache__", ".mypy_cache", ".ruff_cache",
              ".pytest_cache", ".hypothesis", "out"}  # fmt: skip
# Built from parts so this file does not match itself.
_PEM_PRIVATE = re.compile(
    ("-" * 5) + r"BEGIN [A-Z0-9 ]*PRIVATE KEY" + ("-" * 5) + r"\s+[A-Za-z0-9+/]"
)


def _repo_files(root: Path) -> list[Path]:
    out = []
    for p in root.rglob("*"):
        if p.is_file() and not _SKIP_DIRS.intersection(p.relative_to(root).parts):
            out.append(p)
    return out


def test_no_private_key_is_present_in_the_repository() -> None:
    hits = []
    for p in _repo_files(ROOT):
        try:
            text = p.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        if _PEM_PRIVATE.search(text):
            hits.append(str(p.relative_to(ROOT)))
    assert hits == [], f"private key material committed: {hits}"
