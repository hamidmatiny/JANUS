"""ADR-0022 fix 7: finite string concatenation in JavaScript, same file only."""

from pathlib import Path

from janus.core.classifier import default_classifier
from janus.detectors.source.detector import SourceDetector

DET = SourceDetector()

FACTORY = """const crypto = require('crypto');

function macFor(size) {
  return (data, key) => crypto.createHmac('sha' + size, key).update(data).digest();
}

function signerFor(size) {
  return (data, key) => crypto.createSign('RSA-SHA' + size).update(data).sign(key);
}

const byFamily = { mac: macFor, sig: signerFor };

module.exports = function pick(name) {
  const m = name.match(/^(mac|sig)-(224|384)$/);
  if (!m) throw new Error('unsupported');
  const size = m[2];
  return byFamily[m[1]](size);
};
"""


def _obs(tmp_path: Path, name: str, code: str) -> list[tuple[int, str | None, str]]:
    f = tmp_path / name
    f.write_text(code, encoding="utf-8")
    clf = default_classifier()
    out = []
    for o in DET.detect(f, name):
        rid = "<unresolved>" if o.unresolved else clf.classify_asset(o.crypto).rule_id
        out.append((o.location.line or 0, rid, o.crypto.properties.get("resolved_by", "")))
    return sorted(out, key=lambda x: (x[0], str(x[1])))


def test_regex_group_through_an_object_table_of_functions(tmp_path: Path) -> None:
    assert _obs(tmp_path, "f.js", FACTORY) == [
        (4, "sha224", "concatenation"),
        (4, "sha384", "concatenation"),
        (8, "rsa", "concatenation"),  # once, not once per size
        (8, "sha224", "concatenation"),
        (8, "sha384", "concatenation"),
    ]


def test_every_direct_caller_agrees_gives_an_exact_finding(tmp_path: Path) -> None:
    code = (
        "const c = require('crypto');\n"
        "function h(n, d) { return c.createHash('sha' + n).update(d).digest(); }\n"
        "function a(d) { return h(512, d); }\n"
        "function b(d) { return h('512', d); }\n"
    )
    assert _obs(tmp_path, "e.js", code) == [(2, "sha512", "")]


def test_unknown_caller_argument_leaves_the_site_unresolved(tmp_path: Path) -> None:
    code = (
        "const c = require('crypto');\n"
        "function h(n, d) { return c.createHash('sha' + n).update(d).digest(); }\n"
        "module.exports = (n, d) => h(n, d);\n"
    )
    assert _obs(tmp_path, "u.js", code) == [(2, "<unresolved>", "")]


def test_non_literal_regex_group_is_not_a_domain(tmp_path: Path) -> None:
    code = (
        "const c = require('crypto');\n"
        "function g(s) { const m = s.match(/^sha(\\\\d+)$/); return c.createHash('sha' + m[1]); }\n"
    )
    assert _obs(tmp_path, "r.js", code) == [(2, "<unresolved>", "")]


def test_one_unknown_caller_makes_the_domain_unknown(tmp_path: Path) -> None:
    """A domain is only finite if every in-file call's argument is known."""
    code = (
        "const c = require('crypto');\n"
        "function h(n, d) { return c.createHash('sha' + n).update(d).digest(); }\n"
        "function a(d) { return h(256, d); }\n"
        "function b(d, x) { return h(x, d); }\n"
    )
    assert _obs(tmp_path, "p.js", code) == [(2, "<unresolved>", "")]
