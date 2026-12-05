"""Schema + loader for ``rules/source_apis.yaml`` (ADR-0004). Recognition data only."""

import re
from functools import cache
from importlib import resources
from pathlib import Path
from typing import Literal, Self

import yaml
from pydantic import BaseModel, ConfigDict, Field, PrivateAttr, field_validator, model_validator

from janus.core.models import CryptoAssetType, Primitive

LanguageKey = Literal["python", "java", "go", "javascript", "c"]
_TRANSFORM_RE = re.compile(
    r"^(?:last|digits|java_transformation|signature|cipher_string|segment:-?\d+|strip:.+|split:.+)$"
)


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class ArgSpec(_Strict):
    """Where to read a value from a call."""

    arg: int | None = None
    kwarg: str | None = None
    property: str | None = None
    callee: bool = False
    transform: list[str] = Field(default_factory=list)

    @field_validator("transform")
    @classmethod
    def _known_transforms(cls, v: list[str]) -> list[str]:
        for t in v:
            if not _TRANSFORM_RE.match(t):
                raise ValueError(f"unknown transform {t!r}")
            if t.startswith("strip:"):
                re.compile(t[6:])
        return v

    @model_validator(mode="after")
    def _has_source(self) -> Self:
        if self.arg is None and self.kwarg is None and not self.callee:
            raise ValueError("ArgSpec needs arg, kwarg or callee")
        return self


class When(_Strict):
    """Guard: the rule applies only if argument ``arg`` (literal or symbol text) matches."""

    arg: int
    regex: str

    @field_validator("regex")
    @classmethod
    def _compiles(cls, v: str) -> str:
        re.compile(v)
        return v


class FollowUp(_Strict):
    method: str
    arg: int = 0


class ApiRule(_Strict):
    calls: list[str] = Field(default_factory=list)
    call_regex: str | None = None
    algorithm: str | None = None
    name: ArgSpec | None = None
    key_size: list[ArgSpec] = Field(default_factory=list)
    key_size_unit: Literal["bits", "bytes"] = "bits"
    key_size_followup: FollowUp | None = None
    parameter_set: ArgSpec | None = None
    parameter_set_unit: Literal["bits", "bytes"] = "bits"  # bytes -> converted to bits
    mode: ArgSpec | None = None
    primitive: Primitive = Primitive.UNKNOWN
    asset_type: CryptoAssetType = CryptoAssetType.ALGORITHM
    ignore: list[str] = Field(default_factory=list)
    # True: matches a qualified constant reference (e.g. Go tls.TLS_RSA_WITH_AES_128_CBC_SHA),
    # never a call. False: matches calls only.
    reference: bool = False
    # Only when argument `arg` matches `regex`, e.g. OSSL_PARAM_construct_utf8_string whose
    # key is OSSL_KDF_PARAM_DIGEST. Several guarded rules may share one call.
    when: When | None = None

    _regex: re.Pattern[str] | None = PrivateAttr(default=None)

    @field_validator("key_size", mode="before")
    @classmethod
    def _coerce_list(cls, v: object) -> object:
        return [v] if isinstance(v, dict) else v

    @model_validator(mode="after")
    def _validate(self) -> Self:
        if bool(self.calls) == bool(self.call_regex):
            raise ValueError("exactly one of `calls` or `call_regex` is required")
        if self.call_regex:
            self._regex = re.compile(self.call_regex)
        has_group = self._regex is not None and "name" in self._regex.groupindex
        sources = [self.algorithm is not None, self.name is not None, has_group]
        if sum(sources) != 1:
            raise ValueError(
                f"rule {self.calls or self.call_regex}: exactly one of algorithm / name / "
                "(?P<name>) group is required"
            )
        return self

    @property
    def regex(self) -> re.Pattern[str] | None:
        return self._regex

    @property
    def label(self) -> str:
        return self.calls[0] if self.calls else str(self.call_regex)


class RuleGroup(_Strict):
    source: str = Field(min_length=10)
    library: str | None = None
    rules: list[ApiRule] = Field(min_length=1)


class BoundRule(BaseModel):
    """An ApiRule plus the group-level context it inherits."""

    model_config = ConfigDict(frozen=True)
    rule: ApiRule
    library: str | None
    source: str


class UsageContext(_Strict):
    """Calls whose arguments re-type a nested hash: ``HMAC(EVP_sha1(), ...)`` -> mac."""

    calls: list[str] = Field(min_length=1)
    primitive: Literal[Primitive.MAC, Primitive.KDF]


class SourceApiRules(_Strict):
    schema_version: Literal[1]
    version: str = Field(pattern=r"^\d{4}\.\d{2}\.\d+$")
    c_libraries: dict[str, list[str]] = Field(default_factory=dict)
    languages: dict[LanguageKey, list[RuleGroup]]
    usage_contexts: dict[LanguageKey, list[UsageContext]] = Field(default_factory=dict)

    _exact: dict[str, dict[str, list[BoundRule]]] = PrivateAttr(default_factory=dict)
    _regex: dict[str, list[BoundRule]] = PrivateAttr(default_factory=dict)
    _usage: dict[str, dict[str, Primitive]] = PrivateAttr(default_factory=dict)

    @model_validator(mode="after")
    def _index(self) -> Self:
        for lang, groups in self.languages.items():
            exact: dict[str, list[BoundRule]] = {}
            rx: list[BoundRule] = []
            for g in groups:
                if g.library is not None and g.library not in self.c_libraries:
                    raise ValueError(f"unknown library {g.library!r} in {lang}")
                for r in g.rules:
                    bound = BoundRule(rule=r, library=g.library, source=g.source)
                    if r.call_regex:
                        rx.append(bound)
                    for c in r.calls:
                        exact.setdefault(c, []).append(bound)
            self._exact[lang] = exact
            self._regex[lang] = rx
        for lang, contexts in self.usage_contexts.items():
            index: dict[str, Primitive] = {}
            for ctx in contexts:
                for call in ctx.calls:
                    if index.setdefault(call, ctx.primitive) is not ctx.primitive:
                        raise ValueError(f"usage context {call!r} listed with two primitives")
            self._usage[lang] = index
        return self

    def usage_for(self, lang: str, fqn: str) -> Primitive | None:
        """The usage a call imposes on hash algorithms passed to it, if any."""
        return self._usage.get(lang, {}).get(fqn)

    def match(
        self, lang: str, fqn: str, *, reference: bool = False
    ) -> tuple[BoundRule, re.Match[str] | None] | None:
        """First rule for ``fqn``: call rules by default, constant-reference rules if asked."""
        hits = self.matches(lang, fqn, reference=reference)
        return hits[0] if hits else None

    def matches(
        self, lang: str, fqn: str, *, reference: bool = False
    ) -> list[tuple[BoundRule, re.Match[str] | None]]:
        """Every rule for ``fqn`` in file order: exact names first, then regexes."""
        out: list[tuple[BoundRule, re.Match[str] | None]] = [
            (b, None)
            for b in self._exact.get(lang, {}).get(fqn, [])
            if b.rule.reference is reference
        ]
        for bound in self._regex.get(lang, []):
            if bound.rule.reference is not reference:
                continue
            rx = bound.rule.regex
            m = rx.fullmatch(fqn) if rx is not None else None
            if m:
                out.append((bound, m))
        return out

    def rule_count(self) -> int:
        return sum(len(g.rules) for groups in self.languages.values() for g in groups)


def default_path() -> Path:
    return Path(str(resources.files("janus.rules").joinpath("source_apis.yaml")))


@cache
def load_source_rules(path: Path | None = None) -> SourceApiRules:
    raw = yaml.safe_load((path or default_path()).read_text(encoding="utf-8"))
    return SourceApiRules.model_validate(raw)
