"""ADR-0022 fix 8: same-function constant propagation, defaults and candidate findings."""

from datetime import date
from pathlib import Path

import pytest

from janus.core.classifier import default_classifier
from janus.detectors.source.detector import SourceDetector
from janus.engine import scan
from janus.report.markdown import render_markdown
from janus.report.sarif import to_sarif
from janus.risk.plan import build_plan

DET = SourceDetector()


def _obs(tmp_path: Path, name: str, code: str) -> list[tuple[str | None, str, float, int]]:
    f = tmp_path / name
    f.write_text(code, encoding="utf-8")
    clf = default_classifier()
    out = []
    for o in DET.detect(f, name):
        if o.unresolved:
            out.append(("<unresolved>", "", 0.0, o.location.line or 0))
            continue
        c = clf.classify_asset(o.crypto)
        out.append(
            (
                c.rule_id,
                o.crypto.properties.get("evidence_kind", ""),
                o.confidence,
                o.location.line or 0,
            )
        )
    return out


def test_c_array_initialised_from_a_literal(tmp_path: Path) -> None:
    code = (
        '#include <openssl/evp.h>\nvoid f(void){\n  char md[] = "SHA384";\n'
        "  EVP_get_digestbyname(md);\n}\n"
    )
    assert _obs(tmp_path, "a.c", code) == [("sha384", "", 1.0, 4)]


def test_one_value_in_the_function_is_exact(tmp_path: Path) -> None:
    code = (
        "import hashlib\ndef f(d):\n    alg = 'sha512'\n    if d:\n        alg = 'sha512'\n"
        "    return hashlib.new(alg)\n"
    )
    assert _obs(tmp_path, "e.py", code) == [("sha512", "", 1.0, 6)]


def test_partly_known_assignments_give_candidates(tmp_path: Path) -> None:
    code = (
        "import hashlib\n"
        "def f(args):\n"
        "    if not args:\n"
        "        h = 'sha256'\n"
        "    elif len(args) == 1:\n"
        "        h = 'sha3_256'\n"
        "    else:\n"
        "        h = args[0]\n"
        "    return hashlib.pbkdf2_hmac(h, b'p', b's', 1000)\n"
    )
    assert _obs(tmp_path, "c.py", code) == [
        ("sha256", "candidate", 0.6, 9),
        ("sha3-256", "candidate", 0.6, 9),
    ]


@pytest.mark.parametrize(
    ("name", "code", "rule"),
    [
        (
            "o.py",
            "import hashlib\ndef f(o):\n    return hashlib.new(o.get('h') or 'sha1')\n",
            "sha1",
        ),
        ("t.py", "import hashlib\ndef f(o):\n    return hashlib.new(o if o else 'md5')\n", "md5"),
        (
            "d.js",
            "const c = require('crypto');\n"
            "function f(o) { return c.createHash(o.h || 'sha384'); }\n",
            "sha384",
        ),
        (
            "q.js",
            "const c = require('crypto');\n"
            "function f(o) { return c.createHash(o ? o.h : 'sha224'); }\n",
            "sha224",
        ),
    ],
)
def test_default_branch_is_a_candidate(tmp_path: Path, name: str, code: str, rule: str) -> None:
    assert _obs(tmp_path, name, code) == [
        (rule, "candidate", 0.6, 3 if name.endswith(".py") else 2)
    ]


def test_assignment_in_another_function_does_not_leak(tmp_path: Path) -> None:
    code = (
        "import hashlib\n"
        "def a():\n    alg = 'md5'\n    return alg\n"
        "def b():\n    alg = 'sha1'\n    return alg\n"
        "def c(alg_in):\n    return hashlib.new(alg)\n"  # `alg` is not assigned in c()
    )
    assert _obs(tmp_path, "l.py", code) == [("<unresolved>", "", 0.0, 9)]


def test_candidates_are_shown_as_possible_everywhere(tmp_path: Path) -> None:
    (tmp_path / "p.py").write_text(
        "import hashlib\ndef f(o):\n    return hashlib.new(o.h or 'sha1')\n", encoding="utf-8"
    )
    result = scan(tmp_path)
    [f] = result.findings
    assert f.crypto_asset.properties["evidence_kind"] == "candidate"
    assert "SHA-1 (possible)" in render_markdown(result)
    [r] = to_sarif(result)["runs"][0]["results"]
    assert r["level"] == "note"
    assert r["message"]["text"].startswith("Possible: ")
    plan, _ = build_plan(result, as_of=date(2026, 12, 5))
    [item] = [i for g in plan.groups for i in g.items]
    assert item.needs_review
    assert any(x.startswith("candidate algorithm (one of 1") for x in item.review_reasons)
    assert item.algorithm.endswith("(possible)")
