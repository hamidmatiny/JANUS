"""Benchmark scoring against hand-labelled ground truth (ADR-0006).

Matching key: detector, file, line (any of the label's lines, or any line when the label
has none), and rule id (or, for ``name`` labels, the normalised name of a policy-unmatched
finding). Key size and risk are scored separately, so a detection with a wrong parameter
still counts as a detection. Dependency findings collapse to one item per (file, line).
"""

from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal, Self

import yaml
from pydantic import BaseModel, ConfigDict, Field, PositiveInt, model_validator

from janus.core.classifier import Classifier, default_classifier
from janus.core.models import Primitive, QuantumRisk, ScanResult
from janus.core.rules import normalise
from janus.engine import scan

DEPS = "deps"
LABELS_FILE = "labels.yaml"
Json = dict[str, Any]


class Label(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str = Field(min_length=1)
    detector: str = Field(min_length=1)
    file: str = Field(min_length=1)
    line: PositiveInt | list[PositiveInt] | None = None
    rule_id: str | None = None
    name: str | None = None
    package: str | None = None
    key_size: PositiveInt | None = None
    parameter_set: str | None = None
    usage: Primitive | None = None
    risk: QuantumRisk | None = None
    tags: list[str] = Field(default_factory=list)
    note: str | None = None

    @model_validator(mode="after")
    def _shape(self) -> Self:
        if self.detector == DEPS:
            if not self.package:
                raise ValueError(f"{self.id}: dependency labels need 'package'")
        elif (self.rule_id is None) == (self.name is None):
            raise ValueError(f"{self.id}: set exactly one of 'rule_id' or 'name'")
        elif self.risk is None:
            raise ValueError(f"{self.id}: algorithm labels need 'risk'")
        return self

    @property
    def lines(self) -> frozenset[int] | None:
        if self.line is None:
            return None
        return frozenset(self.line if isinstance(self.line, list) else [self.line])


class LabelFile(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: Literal[1]
    item: str = Field(min_length=1)
    policy_version: str
    description: str
    clean_files: list[str] = Field(default_factory=list)
    labels: list[Label]

    @model_validator(mode="after")
    def _unique_ids(self) -> Self:
        dupes = [i for i, n in Counter(lb.id for lb in self.labels).items() if n > 1]
        if dupes:
            raise ValueError(f"duplicate label ids: {dupes}")
        return self


def load_labels(path: Path) -> LabelFile:
    return LabelFile.model_validate(yaml.safe_load(path.read_text(encoding="utf-8")))


@dataclass(frozen=True, slots=True)
class Prediction:
    """One scored unit from the scan (a finding, or a collapsed dependency line)."""

    index: int
    detector: str
    file: str
    line: int | None
    rule_id: str | None
    name: str
    key_size: int | None
    risk: QuantumRisk | None
    evidence: str | None


def _round(value: float | None) -> float | None:
    return None if value is None else round(value, 4)


@dataclass
class Counts:
    tp: int = 0
    fp: int = 0
    fn: int = 0

    def as_dict(self) -> Json:
        p = self.tp / (self.tp + self.fp) if self.tp + self.fp else None
        r = self.tp / (self.tp + self.fn) if self.tp + self.fn else None
        f1 = 2 * p * r / (p + r) if p is not None and r is not None and p + r > 0 else None
        return {
            "tp": self.tp,
            "fp": self.fp,
            "fn": self.fn,
            "precision": _round(p),
            "recall": _round(r),
            "f1": _round(f1),
        }


def predictions(result: ScanResult) -> list[Prediction]:
    out: list[Prediction] = []
    seen_deps: set[tuple[str, int | None]] = set()
    for i, f in enumerate(result.findings):
        path = f.location.path or f.location.endpoint or ""
        if f.detector == DEPS:
            key = (path, f.location.line)
            if key in seen_deps:
                continue
            seen_deps.add(key)
            pkg = f.crypto_asset.properties.get("package", f.crypto_asset.name)
            out.append(
                Prediction(i, DEPS, path, f.location.line, None, pkg, None, None, f.evidence)
            )
            continue
        c = f.classification
        out.append(
            Prediction(
                i,
                f.detector,
                path,
                f.location.line,
                c.rule_id,
                normalise(f.crypto_asset.name),
                c.key_size,
                c.quantum_risk,
                f.evidence,
            )
        )
    return out


def _matches(label: Label, pred: Prediction) -> bool:
    if label.detector != pred.detector or label.file != pred.file:
        return False
    lines = label.lines
    if lines is not None and pred.line not in lines:
        return False
    if label.detector == DEPS:
        return True
    if label.rule_id is not None:
        return pred.rule_id == label.rule_id
    return pred.rule_id is None and label.name is not None and pred.name == normalise(label.name)


def match(labels: list[Label], preds: list[Prediction]) -> dict[str, Prediction]:
    """One-to-one matching; exact key-size agreement is preferred (ADR-0006)."""
    pairs: dict[str, Prediction] = {}
    used: set[int] = set()
    for exact_pass in (True, False):
        for label in labels:
            if label.id in pairs:
                continue
            for pred in preds:
                if pred.index in used or not _matches(label, pred):
                    continue
                if exact_pass and label.key_size is not None and pred.key_size != label.key_size:
                    continue
                pairs[label.id] = pred
                used.add(pred.index)
                break
    return pairs


@dataclass
class Score:
    per_detector: dict[str, Counts] = field(default_factory=lambda: defaultdict(Counts))
    per_risk: dict[str, Counts] = field(default_factory=lambda: defaultdict(Counts))
    per_tag: dict[str, Counts] = field(default_factory=lambda: defaultdict(Counts))
    key_size_total: int = 0
    key_size_correct: int = 0
    clean_file_fps: int = 0
    misses: list[Json] = field(default_factory=list)
    false_positives: list[Json] = field(default_factory=list)
    risk_mismatches: list[Json] = field(default_factory=list)
    policy_drift: list[Json] = field(default_factory=list)
    errors: list[Json] = field(default_factory=list)

    def overall(self) -> Counts:
        total = Counts()
        for c in self.per_detector.values():
            total.tp, total.fp, total.fn = total.tp + c.tp, total.fp + c.fp, total.fn + c.fn
        return total


def _label_ref(item: str, lb: Label) -> Json:
    return {
        "item": item,
        "label": lb.id,
        "detector": lb.detector,
        "file": lb.file,
        "line": lb.line,
        "expected": lb.rule_id or lb.name or lb.package,
        "key_size": lb.key_size,
        "risk": lb.risk.value if lb.risk else None,
        "tags": lb.tags,
        "note": lb.note,
    }


def score_item(
    item_dir: Path, score: Score, classifier: Classifier | None = None
) -> tuple[LabelFile, ScanResult]:
    """Scan one corpus item and add its counts to ``score``."""
    clf = classifier or default_classifier()
    labels = load_labels(item_dir / LABELS_FILE)
    result = scan(item_dir, classifier=clf)
    preds = [p for p in predictions(result) if p.file != LABELS_FILE]
    item = labels.item
    score.errors += [{"item": item, **e.model_dump()} for e in result.errors]

    for lb in labels.labels:  # labels must agree with the current policy
        if lb.detector == DEPS:
            continue
        c = clf.classify(
            lb.rule_id or lb.name,
            key_size=lb.key_size,
            parameter_set=lb.parameter_set,
            usage=lb.usage,
        )
        if c.rule_id != lb.rule_id or c.quantum_risk is not lb.risk:
            score.policy_drift.append(
                {
                    **_label_ref(item, lb),
                    "policy_rule": c.rule_id,
                    "policy_risk": c.quantum_risk.value,
                }
            )

    pairs = match(labels.labels, preds)
    matched_preds = {p.index for p in pairs.values()}
    for lb in labels.labels:
        pred = pairs.get(lb.id)
        det = score.per_detector[lb.detector]
        for tag in lb.tags:
            tag_counts = score.per_tag[tag]
            if pred is None:
                tag_counts.fn += 1
            else:
                tag_counts.tp += 1
        if pred is None:
            det.fn += 1
            if lb.risk is not None:
                score.per_risk[lb.risk.value].fn += 1
            near = sorted(
                {
                    p.rule_id or p.name
                    for p in preds
                    if p.detector == lb.detector
                    and p.file == lb.file
                    and (lb.lines is None or p.line in lb.lines)
                    and p.index not in matched_preds
                }
            )
            reason = f"detected as {', '.join(near)}" if near else "not detected"
            score.misses.append({**_label_ref(item, lb), "reason": reason})
            continue
        det.tp += 1
        if lb.key_size is not None:
            score.key_size_total += 1
            score.key_size_correct += int(pred.key_size == lb.key_size)
        if lb.risk is None or pred.risk is None:
            continue
        if pred.risk is lb.risk:
            score.per_risk[lb.risk.value].tp += 1
        else:
            score.per_risk[pred.risk.value].fp += 1
            score.per_risk[lb.risk.value].fn += 1
            score.risk_mismatches.append(
                {
                    **_label_ref(item, lb),
                    "got_risk": pred.risk.value,
                    "got_key_size": pred.key_size,
                }
            )

    clean = set(labels.clean_files)
    for pred in preds:
        if pred.index in matched_preds:
            continue
        score.per_detector[pred.detector].fp += 1
        if pred.risk is not None:
            score.per_risk[pred.risk.value].fp += 1
        in_clean = pred.file in clean
        score.clean_file_fps += int(in_clean)
        score.false_positives.append(
            {
                "item": item,
                "detector": pred.detector,
                "file": pred.file,
                "line": pred.line,
                "got": pred.rule_id or pred.name,
                "key_size": pred.key_size,
                "risk": pred.risk.value if pred.risk else None,
                "clean_file": in_clean,
                "evidence": pred.evidence,
            }
        )
    return labels, result


def run_benchmark(corpus: Path, classifier: Classifier | None = None) -> Json:
    """Score every ``<corpus>/<item>/labels.yaml`` and return the results document."""
    clf = classifier or default_classifier()
    score = Score()
    items: dict[str, Json] = {}
    n_labels = n_files = 0
    policies: set[str] = set()
    for labels_path in sorted(corpus.glob(f"*/{LABELS_FILE}")):
        item_score = Score()
        labels, result = score_item(labels_path.parent, item_score, clf)
        policies.add(labels.policy_version)
        n_labels += len(labels.labels)
        n_files += sum(1 for p in labels_path.parent.rglob("*") if p.is_file()) - 1
        items[labels.item] = {
            "labels": len(labels.labels),
            "findings": len(result.findings),
            "overall": item_score.overall().as_dict(),
            "per_detector": {k: v.as_dict() for k, v in sorted(item_score.per_detector.items())},
        }
        _merge(score, item_score)

    risk_order = [r.value for r in QuantumRisk]
    return {
        "schema_version": 1,
        "rules_version": clf.rules_version,
        "corpus": {
            "path": corpus.name,
            "items": len(items),
            "labels": n_labels,
            "files": n_files,
            "label_policy_versions": sorted(policies),
        },
        "overall": score.overall().as_dict(),
        "per_detector": {k: v.as_dict() for k, v in sorted(score.per_detector.items())},
        "per_risk_class": {r: score.per_risk[r].as_dict() for r in risk_order},
        "per_tag": {k: v.as_dict() for k, v in sorted(score.per_tag.items())},
        "key_size_accuracy": {
            "correct": score.key_size_correct,
            "total": score.key_size_total,
            "accuracy": round(score.key_size_correct / score.key_size_total, 4)
            if score.key_size_total
            else None,
        },
        "clean_file_false_positives": score.clean_file_fps,
        "items": items,
        "misses": score.misses,
        "false_positives": score.false_positives,
        "risk_mismatches": score.risk_mismatches,
        "label_policy_drift": score.policy_drift,
        "scan_errors": score.errors,
    }


def _merge(into: Score, other: Score) -> None:
    for src, dst in (
        (other.per_detector, into.per_detector),
        (other.per_risk, into.per_risk),
        (other.per_tag, into.per_tag),
    ):
        for k, c in src.items():
            d = dst[k]
            d.tp, d.fp, d.fn = d.tp + c.tp, d.fp + c.fp, d.fn + c.fn
    into.key_size_total += other.key_size_total
    into.key_size_correct += other.key_size_correct
    into.clean_file_fps += other.clean_file_fps
    into.misses += other.misses
    into.false_positives += other.false_positives
    into.risk_mismatches += other.risk_mismatches
    into.policy_drift += other.policy_drift
    into.errors += other.errors
