"""Risk scoring (ADR-0010, docs/risk-model.md): pinned values, worst-case rule, properties.

Pinned expectations are recomputed here from the documented formula with plain arithmetic,
not by calling the module under test, so a formula change cannot silently re-pin itself.
"""

from datetime import date, timedelta

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from janus.core.classifier import default_classifier
from janus.core.models import Exposure, Primitive, QuantumRisk
from janus.core.rules import load_ruleset
from janus.risk.config import SEVERITY_ORDER, default_risk_model
from janus.risk.scoring import (
    ScoreInputs,
    deadline_pressure,
    effective_risk,
    months_remaining,
    mosca_holds,
    score,
)

MODEL = default_risk_model()
RULES = load_ruleset()
CLF = default_classifier()
AS_OF = date(2026, 12, 4)
MONTH = 365.2425 / 12
R = {"BROKEN": 1.0, "VULN": 0.8, "UNKNOWN": 0.5, "WEAK": 0.4, "HYBRID": 0.1, "SAFE": 0.0}
E = {"net": 1.0, "int": 0.6, "off": 0.3}


def _expected(r: float, e: float, h: int, deadline: date, as_of: date = AS_OF) -> float:
    """Plain-arithmetic reference for the amended formula (ADR-0010 amendment 1)."""
    d = min(max(1 - ((deadline - as_of).days / MONTH) / 72, 0), 1)
    return 100 * min(max(r * (0.4 + 0.2 * e + 0.25 * h + 0.15 * d), 0), 1)


# ------------------------------------------------------------------ pinned known inputs


@pytest.mark.parametrize(
    ("inputs", "r", "e", "h", "deadline"),
    [
        # RSA size unknown -> worst case BROKEN; source code (Y=1); defaults internal / X=10
        (ScoreInputs(QuantumRisk.BROKEN_CLASSICAL, Exposure.INTERNAL, 10, 1, False),
         R["BROKEN"], E["int"], 1, date(2031, 12, 31)),
        # AES-128 on a network-facing, high-impact asset holding 25-year secrets
        (ScoreInputs(QuantumRisk.QUANTUM_WEAKENED, Exposure.NETWORK_FACING, 25, 1, True),
         R["WEAK"], E["net"], 1, date(2030, 12, 31)),
        # short shelf life breaks Mosca: 5 + 2 <= 10
        (ScoreInputs(QuantumRisk.QUANTUM_VULNERABLE, Exposure.OFFLINE, 5, 2, False),
         R["VULN"], E["off"], 0, date(2031, 12, 31)),
        # hybrid on firmware (Y=5): 10 + 5 > 10
        (ScoreInputs(QuantumRisk.HYBRID, Exposure.INTERNAL, 10, 5, False),
         R["HYBRID"], E["int"], 1, date(2031, 12, 31)),
    ],
)  # fmt: skip
def test_pinned_scores(inputs: ScoreInputs, r: float, e: float, h: int, deadline: date) -> None:
    s = score(inputs, AS_OF, MODEL)
    assert (s.r, s.e, s.h, s.deadline) == (r, e, h, deadline)
    assert s.priority == pytest.approx(_expected(r, e, h, deadline), abs=1e-9)


def test_documented_worked_examples() -> None:
    """The numbers quoted in docs/risk-model.md."""
    assert round(months_remaining(AS_OF, date(2031, 12, 31)), 2) == 60.88
    assert round(deadline_pressure(AS_OF, date(2031, 12, 31), 72), 4) == 0.1544
    assert round(deadline_pressure(AS_OF, date(2030, 12, 31), 72), 4) == 0.3210
    worked = ScoreInputs(QuantumRisk.BROKEN_CLASSICAL, Exposure.INTERNAL, 10, 1, False)
    assert round(score(worked, AS_OF, MODEL).priority, 4) == 79.3166
    aes = ScoreInputs(QuantumRisk.QUANTUM_WEAKENED, Exposure.NETWORK_FACING, 25, 1, True)
    assert round(score(aes, AS_OF, MODEL).priority, 4) == 35.9260  # additive form gave 65.8150
    safe = ScoreInputs(QuantumRisk.PQC_SAFE, Exposure.NETWORK_FACING, 25, 5, True)
    assert score(safe, AS_OF, MODEL).priority == 0.0  # additive form gave 49.8150


def test_mosca_is_strict_and_d_clamps() -> None:
    assert not mosca_holds(8, 2, 10)  # X + Y == Z is not exposure
    assert mosca_holds(8, 2.5, 10)
    deadline = date(2031, 12, 31)
    assert deadline_pressure(deadline + timedelta(days=30), deadline, 72) == 1.0  # past due
    assert deadline_pressure(date(2024, 1, 1), deadline, 72) == 0.0  # > 72 months out
    assert deadline_pressure(deadline, deadline, 72) == 1.0


# ------------------------------------------------------------------ conservative unknowns


@pytest.mark.parametrize(
    ("name", "kwargs", "effective", "review"),
    [
        ("RSA", {}, QuantumRisk.BROKEN_CLASSICAL, True),  # < 2048 possible
        ("RSA", {"key_size": 3072}, QuantumRisk.QUANTUM_VULNERABLE, False),
        ("RSA", {"key_size": 1024}, QuantumRisk.BROKEN_CLASSICAL, False),
        ("DH", {"key_size": 2048}, QuantumRisk.QUANTUM_VULNERABLE, False),  # can't be group 1
        ("DH", {"parameter_set": "14"}, QuantumRisk.QUANTUM_VULNERABLE, False),
        ("DH", {}, QuantumRisk.BROKEN_CLASSICAL, True),
        ("AES", {}, QuantumRisk.UNKNOWN, True),  # UNKNOWN 0.5 already above WEAKENED 0.4
        ("AES", {"key_size": 256}, QuantumRisk.PQC_SAFE, False),
        ("BLAKE2b", {}, QuantumRisk.QUANTUM_WEAKENED, True),  # < 384-bit output possible
        ("SHA-1", {"usage": Primitive.MAC}, QuantumRisk.QUANTUM_WEAKENED, False),  # no size
        ("ML-KEM", {}, QuantumRisk.PQC_SAFE, True),  # risk unchanged, but CNSA status unknown
        ("NotACipher-9", {}, QuantumRisk.UNKNOWN, True),
    ],
)
def test_effective_risk(
    name: str, kwargs: dict[str, object], effective: QuantumRisk, review: bool
) -> None:
    er = effective_risk(CLF.classify(name, **kwargs), RULES, MODEL)  # type: ignore[arg-type]
    assert (er.risk, er.needs_review) == (effective, review)
    if review:
        assert er.reasons


# ------------------------------------------------------------------ properties (hypothesis)

risks = st.sampled_from(list(QuantumRisk))
exposures = st.sampled_from(list(Exposure))
years = st.floats(min_value=0, max_value=60, allow_nan=False)
migr = st.floats(min_value=0.1, max_value=10, allow_nan=False)
days = st.integers(min_value=-4000, max_value=4000)
SEV = {r: i for i, r in enumerate(reversed(SEVERITY_ORDER))}  # higher = more severe
EXP = {Exposure.OFFLINE: 0, Exposure.INTERNAL: 1, Exposure.NETWORK_FACING: 2}


def _p(risk: QuantumRisk, exp: Exposure, x: float, y: float, hi: bool, as_of: date) -> float:
    return score(ScoreInputs(risk, exp, x, y, hi), as_of, MODEL).priority


@settings(max_examples=300, deadline=None)
@given(risks, risks, exposures, years, migr, st.booleans(), days)
def test_worse_risk_class_never_lowers(
    a: QuantumRisk, b: QuantumRisk, exp: Exposure, x: float, y: float, hi: bool, d: int
) -> None:
    lo, hi_risk = sorted((a, b), key=SEV.__getitem__)
    when = AS_OF + timedelta(days=d)
    assert _p(hi_risk, exp, x, y, hi, when) >= _p(lo, exp, x, y, hi, when)


@settings(max_examples=300, deadline=None)
@given(risks, exposures, exposures, years, migr, st.booleans(), days)
def test_more_exposure_never_lowers(
    risk: QuantumRisk, a: Exposure, b: Exposure, x: float, y: float, hi: bool, d: int
) -> None:
    lo, high = sorted((a, b), key=EXP.__getitem__)
    when = AS_OF + timedelta(days=d)
    assert _p(risk, high, x, y, hi, when) >= _p(risk, lo, x, y, hi, when)


@settings(max_examples=300, deadline=None)
@given(risks, exposures, years, years, migr, st.booleans(), days)
def test_longer_shelf_life_never_lowers(
    risk: QuantumRisk, exp: Exposure, a: float, b: float, y: float, hi: bool, d: int
) -> None:
    when = AS_OF + timedelta(days=d)
    assert _p(risk, exp, max(a, b), y, hi, when) >= _p(risk, exp, min(a, b), y, hi, when)


@settings(max_examples=300, deadline=None)
@given(risks, exposures, years, migr, st.booleans(), days, st.integers(0, 3000))
def test_more_deadline_pressure_never_lowers(
    risk: QuantumRisk, exp: Exposure, x: float, y: float, hi: bool, d: int, later: int
) -> None:
    early = AS_OF + timedelta(days=d)
    assert _p(risk, exp, x, y, hi, early + timedelta(days=later)) >= _p(risk, exp, x, y, hi, early)
    # an earlier deadline (high-impact) is more pressure, never less
    assert _p(risk, exp, x, y, True, early) >= _p(risk, exp, x, y, False, early)


@settings(max_examples=300, deadline=None)
@given(risks, exposures, years, migr, st.booleans(), days)
def test_priority_is_bounded(
    risk: QuantumRisk, exp: Exposure, x: float, y: float, hi: bool, d: int
) -> None:
    assert 0.0 <= _p(risk, exp, x, y, hi, AS_OF + timedelta(days=d)) <= 100.0


ALGOS = ["RSA", "DSA", "DH", "ECDSA", "ECDH", "AES", "Camellia", "BLAKE2b", "ML-KEM", "ML-DSA"]


@settings(max_examples=300, deadline=None)
@given(
    st.sampled_from(ALGOS),
    st.sampled_from([None, 128, 160, 192, 224, 256, 384, 512, 1024, 2048, 3072, 4096]),
    st.sampled_from([None, "1", "14", "160", "256", "512", "768", "1024", "65", "87"]),
    exposures,
    years,
    migr,
    st.booleans(),
)
def test_missing_parameters_never_lower_priority(
    name: str, ks: int | None, ps: str | None, exp: Exposure, x: float, y: float, hi: bool
) -> None:
    known = effective_risk(CLF.classify(name, key_size=ks, parameter_set=ps), RULES, MODEL)
    blind = effective_risk(CLF.classify(name), RULES, MODEL)
    assert _p(blind.risk, exp, x, y, hi, AS_OF) >= _p(known.risk, exp, x, y, hi, AS_OF)


@settings(max_examples=300, deadline=None)
@given(exposures, years, migr, st.booleans(), days)
def test_zero_risk_scores_zero_in_any_context(
    exp: Exposure, x: float, y: float, hi: bool, d: int
) -> None:
    """R = 0 => P = 0: context never makes safe crypto urgent (ADR-0010 amendment 1)."""
    assert _p(QuantumRisk.PQC_SAFE, exp, x, y, hi, AS_OF + timedelta(days=d)) == 0.0


BANDS = {
    QuantumRisk.BROKEN_CLASSICAL: (40.0, 100.0),
    QuantumRisk.QUANTUM_VULNERABLE: (32.0, 80.0),
    QuantumRisk.UNKNOWN: (20.0, 50.0),
    QuantumRisk.QUANTUM_WEAKENED: (16.0, 40.0),
    QuantumRisk.HYBRID: (4.0, 10.0),
    QuantumRisk.PQC_SAFE: (0.0, 0.0),
}


@settings(max_examples=500, deadline=None)
@given(risks, exposures, years, migr, st.booleans(), days)
def test_each_risk_class_stays_in_its_band(
    risk: QuantumRisk, exp: Exposure, x: float, y: float, hi: bool, d: int
) -> None:
    lo, hi_band = BANDS[risk]
    p = _p(risk, exp, x, y, hi, AS_OF + timedelta(days=d))
    assert lo - 1e-9 <= p <= hi_band + 1e-9


@settings(max_examples=500, deadline=None)
@given(exposures, exposures, years, years, migr, migr, st.booleans(), st.booleans(), days, days)
def test_broken_never_outranked_by_weakened_hybrid_or_safe(
    e1: Exposure, e2: Exposure, x1: float, x2: float, y1: float, y2: float,
    h1: bool, h2: bool, d1: int, d2: int,
) -> None:  # fmt: skip
    broken = _p(QuantumRisk.BROKEN_CLASSICAL, e1, x1, y1, h1, AS_OF + timedelta(days=d1))
    for weaker in (QuantumRisk.QUANTUM_WEAKENED, QuantumRisk.HYBRID, QuantumRisk.PQC_SAFE):
        assert broken >= _p(weaker, e2, x2, y2, h2, AS_OF + timedelta(days=d2))
