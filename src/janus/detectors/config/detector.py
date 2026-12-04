"""Configuration-file detector (sshd/ssh, nginx, Apache, openssl.cnf, java.security, Terraform)."""

from collections.abc import Callable, Iterator
from pathlib import Path

from janus.core.models import AssetKind, CryptoAsset, Location
from janus.detectors.base import MAX_TEXT_BYTES, Detector, Observation, evidence, read_text
from janus.detectors.config.parsers import (
    ConfigHit,
    parse_java_security,
    parse_openssl_cnf,
    parse_ssh_config,
    parse_terraform,
    parse_webserver,
)

ConfigParser = Callable[[str], Iterator[ConfigHit]]

_SSH_NAMES = frozenset({"sshd_config", "ssh_config"})
_SSH_DIRS = frozenset({"sshd_config.d", "ssh_config.d"})
_WEB_NAMES = frozenset({"nginx.conf", "httpd.conf", "apache2.conf", "ssl.conf"})
_WEB_DIRS = frozenset({"sites-available", "sites-enabled", "conf.d", "conf-enabled"})


def parser_for(path: Path) -> tuple[str, ConfigParser] | None:
    name, suffix, parent = path.name.lower(), path.suffix.lower(), path.parent.name.lower()
    if name in _SSH_NAMES or parent in _SSH_DIRS:
        return "ssh", parse_ssh_config
    if suffix == ".tf":
        return "terraform", parse_terraform
    if name == "java.security" or suffix in (".security", ".properties"):
        return "java", parse_java_security
    if suffix == ".cnf":
        return "openssl", parse_openssl_cnf
    if name in _WEB_NAMES or suffix == ".conf" or (suffix == "" and parent in _WEB_DIRS):
        return "webserver", parse_webserver
    return None


class ConfigDetector(Detector):
    """Reports algorithms and protocol versions *enabled* by configuration."""

    name = "config"
    asset_kind = AssetKind.CONFIG

    def accepts(self, path: Path) -> bool:
        return parser_for(path) is not None and path.stat().st_size <= MAX_TEXT_BYTES

    def detect(self, path: Path, rel: str) -> Iterator[Observation]:
        found = parser_for(path)
        text = read_text(path)
        if found is None or text is None:
            return
        kind, parser = found
        for hit in parser(text):
            yield Observation(
                crypto=CryptoAsset(
                    name=hit.name,
                    asset_type=hit.asset_type,
                    primitive=hit.primitive,
                    key_size=hit.key_size,
                    properties={"config": kind, "directive": hit.directive, **hit.props},
                ),
                location=Location(path=rel, line=hit.line),
                evidence=evidence(hit.text),
            )
