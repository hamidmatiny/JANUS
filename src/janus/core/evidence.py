"""Evidence-kind helpers shared by every output (ADR-0022).

A ``candidate`` finding is one algorithm of a finite set that may reach a crypto call (a
variable with several possible values, a default branch, a table read through a field). It is
possible, not confirmed, and every output must say so.
"""

from janus.core.models import Finding

CANDIDATE = "candidate"


def is_candidate(f: Finding) -> bool:
    return f.crypto_asset.properties.get("evidence_kind") == CANDIDATE


def candidate_set(f: Finding) -> list[str]:
    raw = f.crypto_asset.properties.get("candidates", "")
    return [c for c in raw.split(",") if c]


def possible_suffix(f: Finding) -> str:
    """`` (possible: one of 3 candidates)`` for candidate findings, else ``""``."""
    if not is_candidate(f):
        return ""
    n = len(candidate_set(f))
    return f" (possible: one of {n} candidates)" if n > 1 else " (possible)"
