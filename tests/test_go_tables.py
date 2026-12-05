"""ADR-0022 fix 3: a Go struct field read inside a method resolves to the values the file's
composite literals give it, as candidate findings."""

from pathlib import Path

from janus.core.classifier import default_classifier
from janus.detectors.source.detector import SourceDetector

DET = SourceDetector()

TABLE = """package p

import (
	"crypto"
	"crypto/hmac"
)

type scheme struct {
	label string
	hash  crypto.Hash
	bits  int
}

var (
	fast   = &scheme{"f", crypto.SHA256, 128}
	strong = &scheme{label: "s", hash: crypto.SHA512, bits: 256}
)

func (s *scheme) digest(b []byte) []byte {
	h := s.hash.New()
	h.Write(b)
	return h.Sum(nil)
}

func (s *scheme) tag(k, b []byte) []byte {
	m := hmac.New(s.hash.New, k)
	m.Write(b)
	return m.Sum(nil)
}

func size(s *scheme) int { return s.bits }
"""


def _obs(tmp_path: Path, code: str) -> list[tuple[int, str | None, str, str]]:
    f = tmp_path / "t.go"
    f.write_text(code, encoding="utf-8")
    clf = default_classifier()
    out = []
    for o in DET.detect(f, "t.go"):
        props = o.crypto.properties
        rid = None if o.unresolved else clf.classify_asset(o.crypto).rule_id
        out.append(
            (
                o.location.line or 0,
                rid,
                props.get("evidence_kind", ""),
                props.get("resolved_by", ""),
            )
        )
    return sorted(out, key=lambda x: (x[0], str(x[1])))


def test_positional_and_keyed_literals_feed_the_field(tmp_path: Path) -> None:
    obs = _obs(tmp_path, TABLE)
    assert (15, "sha256", "", "") in obs  # the table entries themselves (crypto.Hash constants)
    assert (16, "sha512", "", "") in obs
    assert [o for o in obs if o[0] == 20] == [
        (20, "sha256", "candidate", "table"),
        (20, "sha512", "candidate", "table"),
    ]
    assert [o for o in obs if o[0] == 26] == [
        (26, "sha256", "candidate", "table"),
        (26, "sha512", "candidate", "table"),
    ]


def test_promoted_field_of_an_embedded_struct(tmp_path: Path) -> None:
    code = """package p

import "crypto"

type base struct{ H crypto.Hash }
type wrapped struct {
	*base
	extra int
}

var w = &wrapped{base: &base{H: crypto.SHA384}}

func (x *wrapped) run() { _ = x.H.New() }
"""
    assert [o for o in _obs(tmp_path, code) if o[0] == 13] == [(13, "sha384", "candidate", "table")]


def test_field_with_non_crypto_values_is_left_alone(tmp_path: Path) -> None:
    code = """package p

type opt struct{ New func() int }

var o = &opt{New: makeOne}

func (x *opt) run() { _ = x.New() }
"""
    assert _obs(tmp_path, code) == []


def test_literal_hash_new_call_is_one_finding(tmp_path: Path) -> None:
    code = 'package p\n\nimport "crypto"\n\nfunc f() { _ = crypto.SHA3_256.New() }\n'
    assert _obs(tmp_path, code) == [(5, "sha3-256", "", "")]
