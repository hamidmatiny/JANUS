"""Dependency detector tests."""

from pathlib import Path

import pytest

from janus.core.classifier import default_classifier
from janus.core.models import QuantumRisk
from janus.detectors.deps.detector import (
    CryptoLibraryCatalog,
    DependencyDetector,
    load_catalog,
    normalise_package,
    parser_for,
)
from tests.conftest import FIXTURES

DET = DependencyDetector()
DEPS = FIXTURES / "deps"


def _found(path: Path) -> set[tuple[str, str | None, int | None]]:
    return {
        (o.crypto.name, o.crypto.library_version, o.location.line)
        for o in DET.detect(path, path.name)
    }


@pytest.mark.parametrize(
    ("file", "expected"),
    [
        (
            "requirements.txt",
            {
                ("pyca/cryptography", "44.0.1", 3),
                ("RSA", "4.9", 4),
                ("ECDSA", "0.19.0", 5),
                ("Ed25519", "1.5.0", 6),
                ("X25519", "1.5.0", 6),
            },
        ),
        (
            "pyproject.toml",
            {("PyCryptodome", "3.21.0", 5), ("ML-KEM", "0.12.0", 10), ("ML-DSA", "0.12.0", 10)},
        ),
        (
            "package.json",
            {
                ("node-forge", "1.3.1", 6),
                ("Ed25519", "1.0.3", 7),
                ("X25519", "1.0.3", 7),
                ("ML-KEM", "0.2.1", 10),
                ("ML-DSA", "0.2.1", 10),
                ("SLH-DSA", "0.2.1", 10),
            },
        ),
        (
            "package-lock.json",
            {("node-forge", "1.3.1", 6), ("ECDSA", "6.6.1", 7), ("EdDSA", "6.6.1", 7)},
        ),
        (
            "go.mod",
            {
                ("ML-KEM", "v1.6.1", 6),
                ("ML-DSA", "v1.6.1", 6),
                ("X25519", "v1.6.1", 6),
                ("Ed25519", "v1.6.1", 6),
                ("golang.org/x/crypto", "v0.36.0", 7),
            },
        ),
        ("pom.xml", {("Bouncy Castle", "1.80", 7)}),
        ("build.gradle", {("Google Tink", "1.16.0", 2)}),
        ("Cargo.toml", {("ring", "0.17.8", 6), ("RSA", "0.9.7", 7)}),
        ("Cargo.lock", {("ML-KEM", "0.2.1", 4)}),
        ("conanfile.txt", {("OpenSSL", "3.4.1", 2)}),
        (
            "vcpkg.json",
            {
                ("Mbed TLS", None, 3),
                ("ML-KEM", "0.12.0", 3),
                ("ML-DSA", "0.12.0", 3),
                ("SLH-DSA", "0.12.0", 3),
            },
        ),
        ("CMakeLists.txt", {("OpenSSL", "3.0", 3)}),
    ],
)
def test_manifest_fixtures(file: str, expected: set[tuple[str, str | None, int | None]]) -> None:
    assert _found(DEPS / file) == expected


def test_classification_of_dependency_findings() -> None:
    clf = default_classifier()
    risks = {
        o.crypto.name: clf.classify_asset(o.crypto).quantum_risk
        for o in DET.detect(DEPS / "requirements.txt", "requirements.txt")
    }
    assert risks["RSA"] is QuantumRisk.QUANTUM_VULNERABLE
    assert risks["pyca/cryptography"] is QuantumRisk.UNKNOWN  # general-purpose library


def test_dependency_properties() -> None:
    obs = next(iter(DET.detect(DEPS / "go.mod", "go.mod")))
    assert obs.crypto.library == "Cloudflare CIRCL"
    assert obs.crypto.properties["ecosystem"] == "go"
    assert obs.evidence is not None
    assert "github.com/cloudflare/circl" in obs.evidence


@pytest.mark.parametrize(
    ("name", "content", "expected"),
    [
        (
            "poetry.lock",
            '[[package]]\nname = "pycryptodome"\nversion = "3.21.0"\n',
            {("PyCryptodome", "3.21.0")},
        ),
        (
            "uv.lock",
            '[[package]]\nname = "PyNaCl"\nversion = "1.5.0"\n',
            {("Ed25519", "1.5.0"), ("X25519", "1.5.0")},
        ),
        (
            "Pipfile.lock",
            '{"default": {"rsa": {"version": "==4.9"}}, "develop": {}}',
            {("RSA", "4.9")},
        ),
        (
            "package-lock.json",
            '{"lockfileVersion": 1, "dependencies": {"node-rsa": {"version": "1.1.1"}}}',
            {("RSA", "1.1.1")},
        ),
        (
            "pyproject.toml",
            '[tool.poetry.dependencies]\npython = "^3.12"\ncryptography = {version = "^44.0"}\n'
            '[dependency-groups]\ndev = ["ecdsa==0.19.0", {include-group = "x"}]\n',
            {("pyca/cryptography", "44.0"), ("ECDSA", "0.19.0")},
        ),
        (
            "pom.xml",
            "<project><dependencies><dependency><groupId>org.bouncycastle</groupId>"
            "<artifactId>bcprov-jdk18on</artifactId></dependency>"
            "<dependency><artifactId>orphan</artifactId></dependency></dependencies></project>",
            {("Bouncy Castle", None)},
        ),
        ("requirements-dev.txt", "git+https://x/y.git\n\n# c\nrsa\n", {("RSA", None)}),
    ],
)
def test_other_formats(
    tmp_path: Path, name: str, content: str, expected: set[tuple[str, str | None]]
) -> None:
    f = tmp_path / name
    f.write_text(content, encoding="utf-8")
    assert DET.accepts(f)
    assert {(o.crypto.name, o.crypto.library_version) for o in DET.detect(f, name)} == expected


def test_unrelated_files_not_accepted(tmp_path: Path) -> None:
    for name in ("README.md", "setup.cfg", "data.json"):
        assert parser_for(tmp_path / name) is None


def test_duplicate_versions_are_deduplicated(tmp_path: Path) -> None:
    f = tmp_path / "requirements.txt"
    f.write_text("rsa==4.9\nrsa==4.9\nrsa==4.8\n", encoding="utf-8")
    assert len(list(DET.detect(f, f.name))) == 2


def test_pep503_normalisation() -> None:
    assert normalise_package("pypi", "PyNaCl") == "pynacl"
    assert normalise_package("pypi", "liboqs_python") == "liboqs-python"
    assert normalise_package("npm", "@Noble/Curves") == "@noble/curves"


def test_catalog_rejects_duplicate_packages() -> None:
    cat = CryptoLibraryCatalog.model_validate(
        {
            "schema_version": 1,
            "version": "x",
            "libraries": [
                {"id": "a", "name": "A", "ecosystem": "pypi", "packages": ["dup"]},
                {"id": "b", "name": "B", "ecosystem": "pypi", "packages": ["Dup"]},
            ],
        }
    )
    with pytest.raises(ValueError, match="listed twice"):
        cat.index()


def test_bundled_catalog_is_consistent() -> None:
    cat = load_catalog()
    assert len(cat.libraries) >= 40
    cat.index()  # no duplicates
    clf = default_classifier()
    for lib in cat.libraries:
        for algo in lib.algorithms:
            assert clf.classify(algo).rule_id is not None, (lib.id, algo)


@pytest.mark.parametrize(
    ("name", "content", "library"),
    [
        ("requirements.txt", "argon2-cffi==23.1.0\n", "argon2-cffi (Argon2 password hashing)"),
        (
            "package.json",
            '{"dependencies": {"bcryptjs": "2.4.3"}}',
            "bcryptjs (bcrypt password hashing)",
        ),
    ],
)
def test_password_hashing_libraries(tmp_path: Path, name: str, content: str, library: str) -> None:
    f = tmp_path / name
    f.write_text(content, encoding="utf-8")
    [obs] = list(DET.detect(f, name))
    assert obs.crypto.library == library
    assert obs.crypto.properties["general_purpose"] == "true"
    # no policy entry for Argon2/bcrypt yet: reported for review, never guessed
    assert default_classifier().classify_asset(obs.crypto).quantum_risk is QuantumRisk.UNKNOWN


def test_jwk_to_pem_is_a_crypto_library_with_a_source(tmp_path: Path) -> None:
    """Phase 9 fix 14: jwk-to-pem does EC curve arithmetic (via elliptic) itself."""
    from janus.detectors.deps.detector import DependencyDetector, load_catalog

    pkg = tmp_path / "package.json"
    pkg.write_text('{"dependencies": {"jwk-to-pem": "^2.0.5"}}\n', encoding="utf-8")
    obs = list(DependencyDetector().detect(pkg, "package.json"))
    assert [o.crypto.properties.get("package") for o in obs] == ["jwk-to-pem"]
    [lib] = [lib for lib in load_catalog().libraries if lib.id == "jwk-to-pem"]
    assert lib.source is not None
    assert "elliptic" in lib.source
