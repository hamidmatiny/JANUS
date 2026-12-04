"""Pure scoring functions (ADR-0010; formulas in docs/risk-model.md).

No clock, no I/O, no global state: every input is an argument. ``as_of`` is always passed in.
"""

from dataclasses import dataclass
from datetime import date

from janus.core.models import Classification, Exposure, Primitive, QuantumRisk
from janus.core.rules import AlgorithmRule, Condition, RuleSet
from janus.risk.config import RiskModel, Weights

DAYS_PER_MONTH = 365.2425 / 12  # mean Gregorian month


def clamp(value: float, lo: float = 0.0, hi: float = 1.0) -> float:
    return min(max(value, lo), hi)


def mosca_holds(shelf_life_years: float, migration_years: float, years_to_crqc: float) -> bool:
    """Mosca's inequality X + Y > Z (harvest-now-decrypt-later exposure)."""
    return shelf_life_years + migration_years > years_to_crqc


def months_remaining(as_of: date, deadline: date) -> float:
    """Fractional months from ``as_of`` to ``deadline`` (negative once the deadline passed)."""
    return (deadline - as_of).days / DAYS_PER_MONTH


def deadline_pressure(as_of: date, deadline: date, horizon_months: float) -> float:
    """D = clamp(1 - months_remaining / horizon, 0, 1)."""
    return clamp(1.0 - months_remaining(as_of, deadline) / horizon_months)


def priority(r: float, e: float, h: float, d: float, w: Weights) -> float:
    """P = 100 * clamp(R * (w_r + w_e E + w_h H + w_d D), 0, 1).

    Context (E, H, D) scales with risk: safe crypto (R = 0) scores 0 whatever its context,
    and Mosca only matters for breakable crypto (ADR-0010 amendment 1).
    """
    return 100.0 * clamp(r * (w.risk + w.exposure * e + w.hndl * h + w.deadline * d))


@dataclass(frozen=True, slots=True)
class EffectiveRisk:
    risk: QuantumRisk
    needs_review: bool
    reasons: tuple[str, ...]


def _possible(
    cond: Condition, key_size: int | None, param: str | None, usage: Primitive | None
) -> tuple[bool, bool]:
    """(could this condition hold?, did it depend on a missing parameter?)."""
    ks_set = cond.key_size_lt is not None or cond.key_size_gte is not None or cond.key_size_in
    ps_set = cond.parameter_set_in is not None or cond.parameter_set_lt is not None
    relies = bool((ks_set and key_size is None) or (ps_set and param is None))
    probe = Condition.model_construct(
        key_size_lt=None if key_size is None else cond.key_size_lt,
        key_size_gte=None if key_size is None else cond.key_size_gte,
        key_size_in=None if key_size is None else cond.key_size_in,
        parameter_set_in=None if param is None else cond.parameter_set_in,
        parameter_set_lt=None if param is None else cond.parameter_set_lt,
        usage_in=cond.usage_in,
    )
    return probe.matches(key_size, param, usage), relies


def effective_risk(c: Classification, rules: RuleSet, model: RiskModel) -> EffectiveRisk:
    """The risk class to score: worst case over what missing parameters could hide (ADR-0010)."""
    if c.rule_id is None:
        return EffectiveRisk(QuantumRisk.UNKNOWN, True, ("no classification rule matched",))
    rule: AlgorithmRule = rules.get(c.rule_id)
    usage = None if c.primitive is rule.primitive else c.primitive
    outcomes: list[tuple[QuantumRisk, str]] = []
    # Key size and parameter set encode the same strength (DH-2048 is group 14, never group 1):
    # strength is unknown only when NEITHER is known; then every outcome is possible.
    strength_unknown = c.key_size is None and c.parameter_set is None
    for ov in rule.overrides if strength_unknown else ():
        could, relies = _possible(ov.when, c.key_size, c.parameter_set, usage)
        if could and relies:
            missing = "key size / parameter set"
            outcomes.append((ov.quantum_risk or rule.quantum_risk, missing))
    worst = c.quantum_risk
    reasons: list[str] = []
    for risk, missing in outcomes:
        if model.risk_class[risk] > model.risk_class[worst]:
            worst = risk
            reasons = [f"{missing} unknown: scored as worst case {risk.value}"]
    if outcomes and not reasons:
        reasons = [
            f"{outcomes[0][1]} unknown: classified {c.quantum_risk.value} (already worst case)"
        ]
    if c.quantum_risk is QuantumRisk.UNKNOWN and not reasons:
        reasons = ["parameters undeterminable (UNKNOWN)"]
    needs_review = bool(outcomes) or worst is QuantumRisk.UNKNOWN
    return EffectiveRisk(worst, needs_review, tuple(reasons))


@dataclass(frozen=True, slots=True)
class ScoreInputs:
    risk: QuantumRisk
    exposure: Exposure
    shelf_life_years: float
    migration_years: float
    high_impact: bool


@dataclass(frozen=True, slots=True)
class Score:
    priority: float
    r: float
    e: float
    h: int
    d: float
    deadline: date
    mosca_holds: bool


def score(inputs: ScoreInputs, as_of: date, model: RiskModel) -> Score:
    """Full priority computation for one item (all terms recorded for the plan)."""
    r = model.risk_class[inputs.risk]
    e = model.exposure[inputs.exposure]
    holds = mosca_holds(inputs.shelf_life_years, inputs.migration_years, model.years_to_crqc)
    h = 1 if holds else 0
    deadline = model.deadlines.high_impact if inputs.high_impact else model.deadlines.default
    d = deadline_pressure(as_of, deadline, model.deadline_horizon_months)
    return Score(priority(r, e, h, d, model.weights), r, e, h, d, deadline, holds)
