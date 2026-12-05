"""Dependency manifest / lockfile detector: known crypto libraries and their versions.

Parsed formats:
- Python:  requirements*.txt / *.in, pyproject.toml (PEP 621, Poetry, dependency-groups),
           poetry.lock, uv.lock, Pipfile.lock
- npm:     package.json, package-lock.json (v1-v3)
- Go:      go.mod
- Java:    pom.xml (regex-based, never an XML parser on untrusted input), build.gradle(.kts)
- Rust:    Cargo.toml, Cargo.lock
- C/C++:   conanfile.txt, vcpkg.json, CMakeLists.txt find_package()
"""

import json
import re
import tomllib
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from functools import cache
from importlib import resources
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field

from janus.core.models import AssetKind, CryptoAsset, CryptoAssetType, Location, Primitive
from janus.detectors.base import Detector, Observation, read_text

Ecosystem = Literal["pypi", "npm", "go", "maven", "cargo", "native"]


class CryptoLibrary(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    id: str
    name: str
    ecosystem: Ecosystem
    packages: list[str] = Field(min_length=1)
    algorithms: list[str] = Field(default_factory=list)
    # where the claim that the package performs cryptography comes from (Phase 9+ entries)
    source: str | None = None


class CryptoLibraryCatalog(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    schema_version: Literal[1]
    version: str
    libraries: list[CryptoLibrary]

    def index(self) -> dict[tuple[str, str], CryptoLibrary]:
        out: dict[tuple[str, str], CryptoLibrary] = {}
        for lib in self.libraries:
            for pkg in lib.packages:
                key = (lib.ecosystem, normalise_package(lib.ecosystem, pkg))
                if key in out:
                    raise ValueError(f"package {pkg!r} listed twice ({out[key].id}, {lib.id})")
                out[key] = lib
        return out


@cache
def load_catalog(path: Path | None = None) -> CryptoLibraryCatalog:
    p = path or Path(str(resources.files("janus.rules").joinpath("crypto_libraries.yaml")))
    return CryptoLibraryCatalog.model_validate(yaml.safe_load(p.read_text(encoding="utf-8")))


def normalise_package(ecosystem: str, name: str) -> str:
    n = name.strip().lower()
    return re.sub(r"[-_.]+", "-", n) if ecosystem == "pypi" else n


@dataclass(frozen=True, slots=True)
class Dependency:
    ecosystem: Ecosystem
    name: str
    version: str | None
    line: int


# --------------------------------------------------------------------------- helpers


def _line_of(text: str, needle: str, default: int = 1) -> int:
    """1-based line of the first occurrence of ``needle`` (a leading newline is skipped)."""
    idx = text.lower().find(needle.lower())
    if idx < 0:
        return default
    skip = len(needle) - len(needle.lstrip("\n"))
    return text.count("\n", 0, idx + skip) + 1


_PEP508 = re.compile(
    r"^\s*(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*"
    r"(?:(?:===|==|~=|>=|<=|!=|>|<)\s*(?P<version>[^\s;,#)]+))?"
)


def _pep508(spec: str) -> tuple[str, str | None] | None:
    m = _PEP508.match(spec)
    return (m.group("name"), m.group("version")) if m else None


def _pin(version: str | None) -> str | None:
    if not version:
        return None
    v = version.strip().lstrip("=^~<>! v")
    return v or None


# --------------------------------------------------------------------------- parsers


def parse_requirements(text: str) -> Iterator[Dependency]:
    for i, raw in enumerate(text.splitlines(), 1):
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith(("-", "git+", "http:", "https:")):
            continue
        parsed = _pep508(line)
        if parsed:
            yield Dependency("pypi", parsed[0], parsed[1], i)


def parse_pyproject(text: str) -> Iterator[Dependency]:
    data = tomllib.loads(text)
    specs: list[str] = list(data.get("project", {}).get("dependencies", []))
    for group in data.get("project", {}).get("optional-dependencies", {}).values():
        specs.extend(group)
    for group in data.get("dependency-groups", {}).values():
        specs.extend(s for s in group if isinstance(s, str))
    for spec in specs:
        parsed = _pep508(spec)
        if parsed:
            yield Dependency("pypi", parsed[0], parsed[1], _line_of(text, f'"{spec}'))
    poetry = data.get("tool", {}).get("poetry", {}).get("dependencies", {})
    for name, value in poetry.items():
        if name.lower() == "python":
            continue
        version = value if isinstance(value, str) else (value or {}).get("version")
        yield Dependency("pypi", name, _pin(version), _line_of(text, f"\n{name}"))


def _toml_packages(text: str, ecosystem: Ecosystem) -> Iterator[Dependency]:
    for pkg in tomllib.loads(text).get("package", []):
        name = pkg.get("name")
        if name:
            line = _line_of(text, f'name = "{name}"')
            yield Dependency(ecosystem, name, pkg.get("version"), line)


def parse_pipfile_lock(text: str) -> Iterator[Dependency]:
    data = json.loads(text)
    for section in ("default", "develop"):
        for name, info in data.get(section, {}).items():
            yield Dependency("pypi", name, _pin(info.get("version")), _line_of(text, f'"{name}"'))


def parse_package_json(text: str) -> Iterator[Dependency]:
    data = json.loads(text)
    for section in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
        for name, version in (data.get(section) or {}).items():
            v = version if isinstance(version, str) else None
            yield Dependency("npm", name, _pin(v), _line_of(text, f'"{name}"'))


def parse_package_lock(text: str) -> Iterator[Dependency]:
    data = json.loads(text)
    packages: dict[str, Any] = data.get("packages") or {}
    if packages:
        for key, info in packages.items():
            if not key:
                continue  # the root project
            name = info.get("name") or key.rsplit("node_modules/", 1)[-1]
            yield Dependency("npm", name, info.get("version"), _line_of(text, f'"{key}"'))
        return
    for name, info in (data.get("dependencies") or {}).items():
        yield Dependency("npm", name, info.get("version"), _line_of(text, f'"{name}"'))


_GO_REQ = re.compile(
    r"^\s*(?:require\s+)?(?P<mod>[a-zA-Z0-9.\-_/~]+\.[a-z]{2,}[^\s]*)\s+(?P<ver>v[^\s]+)"
)


def parse_go_mod(text: str) -> Iterator[Dependency]:
    for i, raw in enumerate(text.splitlines(), 1):
        line = raw.split("//", 1)[0]
        if line.strip().startswith(("module", "go ", "toolchain", "replace", "exclude", "retract")):
            continue
        m = _GO_REQ.match(line)
        if m:
            yield Dependency("go", m.group("mod"), m.group("ver"), i)


_POM_DEP = re.compile(r"<dependency>(?P<body>.*?)</dependency>", re.DOTALL)
_POM_PROP = re.compile(r"<(?P<k>[\w.\-]+)>(?P<v>[^<]+)</(?P=k)>")


def _pom_tag(body: str, tag: str) -> str | None:
    m = re.search(rf"<{tag}>\s*([^<]+?)\s*</{tag}>", body)
    return m.group(1) if m else None


def parse_pom(text: str) -> Iterator[Dependency]:
    props_block = re.search(r"<properties>(.*?)</properties>", text, re.DOTALL)
    props = (
        {m.group("k"): m.group("v").strip() for m in _POM_PROP.finditer(props_block.group(1))}
        if props_block
        else {}
    )
    for m in _POM_DEP.finditer(text):
        body = m.group("body")
        group, artifact = _pom_tag(body, "groupId"), _pom_tag(body, "artifactId")
        if not group or not artifact:
            continue
        version = _pom_tag(body, "version")
        if version and version.startswith("${"):
            version = props.get(version[2:-1])
        yield Dependency(
            "maven", f"{group}:{artifact}", version, text.count("\n", 0, m.start()) + 1
        )


_GRADLE = re.compile(r"""['"](?P<g>[\w.\-]+):(?P<a>[\w.\-]+)(?::(?P<v>[\w.\-+${}]+))?['"]""")


def parse_gradle(text: str) -> Iterator[Dependency]:
    for i, line in enumerate(text.splitlines(), 1):
        for m in _GRADLE.finditer(line.split("//", 1)[0]):
            yield Dependency("maven", f"{m.group('g')}:{m.group('a')}", m.group("v"), i)


def parse_cargo_toml(text: str) -> Iterator[Dependency]:
    data = tomllib.loads(text)
    for section in ("dependencies", "dev-dependencies", "build-dependencies"):
        for name, value in data.get(section, {}).items():
            version = value if isinstance(value, str) else (value or {}).get("version")
            yield Dependency("cargo", name, _pin(version), _line_of(text, f"\n{name}"))


def parse_conanfile(text: str) -> Iterator[Dependency]:
    in_requires = False
    for i, raw in enumerate(text.splitlines(), 1):
        line = raw.split("#", 1)[0].strip()
        if line.startswith("["):
            in_requires = line.lower() in ("[requires]", "[tool_requires]", "[build_requires]")
            continue
        if in_requires and line:
            name, _, version = line.partition("/")
            yield Dependency("native", name, version.split("@", 1)[0] or None, i)


def parse_vcpkg(text: str) -> Iterator[Dependency]:
    data = json.loads(text)
    for dep in data.get("dependencies", []):
        name = dep if isinstance(dep, str) else dep.get("name")
        if name:
            version = None if isinstance(dep, str) else dep.get("version>=")
            yield Dependency("native", name, version, _line_of(text, f'"{name}"'))


_CMAKE_FIND = re.compile(
    r"find_package\s*\(\s*(?P<name>[A-Za-z0-9_+]+)(?:\s+(?P<ver>\d[\w.]*))?", re.IGNORECASE
)
_CMAKE_ALIASES = {
    "openssl": "openssl",
    "mbedtls": "mbedtls",
    "wolfssl": "wolfssl",
    "sodium": "libsodium",
    "libsodium": "libsodium",
    "botan": "botan",
    "liboqs": "liboqs",
    "cryptopp": "cryptopp",
}


def parse_cmake(text: str) -> Iterator[Dependency]:
    for i, raw in enumerate(text.splitlines(), 1):
        m = _CMAKE_FIND.search(raw.split("#", 1)[0])
        if m and m.group("name").lower() in _CMAKE_ALIASES:
            yield Dependency("native", _CMAKE_ALIASES[m.group("name").lower()], m.group("ver"), i)


Parser = Callable[[str], Iterator[Dependency]]

_BY_NAME: dict[str, Parser] = {
    "pyproject.toml": parse_pyproject,
    "poetry.lock": lambda t: _toml_packages(t, "pypi"),
    "uv.lock": lambda t: _toml_packages(t, "pypi"),
    "pipfile.lock": parse_pipfile_lock,
    "package.json": parse_package_json,
    "package-lock.json": parse_package_lock,
    "go.mod": parse_go_mod,
    "pom.xml": parse_pom,
    "build.gradle": parse_gradle,
    "build.gradle.kts": parse_gradle,
    "cargo.toml": parse_cargo_toml,
    "cargo.lock": lambda t: _toml_packages(t, "cargo"),
    "conanfile.txt": parse_conanfile,
    "vcpkg.json": parse_vcpkg,
    "cmakelists.txt": parse_cmake,
}
_REQUIREMENTS = re.compile(r"^(?:.*requirements.*|constraints)\.(?:txt|in)$", re.IGNORECASE)


def parser_for(path: Path) -> Parser | None:
    name = path.name.lower()
    if name in _BY_NAME:
        return _BY_NAME[name]
    return parse_requirements if _REQUIREMENTS.match(name) else None


class DependencyDetector(Detector):
    """Reports dependencies on known cryptographic libraries (with versions when pinned)."""

    name = "deps"
    asset_kind = AssetKind.DEPENDENCY

    def __init__(self, catalog: CryptoLibraryCatalog | None = None) -> None:
        self.catalog = catalog if catalog is not None else load_catalog()
        self._index = self.catalog.index()

    def accepts(self, path: Path) -> bool:
        return parser_for(path) is not None

    def detect(self, path: Path, rel: str) -> Iterator[Observation]:
        parser = parser_for(path)
        text = read_text(path)
        if parser is None or text is None:
            return
        seen: set[tuple[str, str | None]] = set()
        for dep in parser(text):
            lib = self._index.get((dep.ecosystem, normalise_package(dep.ecosystem, dep.name)))
            if lib is None or (lib.id, dep.version) in seen:
                continue
            seen.add((lib.id, dep.version))
            names = lib.algorithms or [lib.name]
            for algo in names:
                yield Observation(
                    crypto=CryptoAsset(
                        name=algo,
                        asset_type=CryptoAssetType.ALGORITHM,
                        primitive=Primitive.UNKNOWN,
                        library=lib.name,
                        library_version=dep.version,
                        properties={
                            "library_id": lib.id,
                            "package": dep.name,
                            "ecosystem": dep.ecosystem,
                            "general_purpose": str(not lib.algorithms).lower(),
                        },
                    ),
                    location=Location(path=rel, line=dep.line),
                    evidence=f"{dep.ecosystem} dependency {dep.name}"
                    + (f" {dep.version}" if dep.version else ""),
                    confidence=1.0 if lib.algorithms else 0.8,
                )
