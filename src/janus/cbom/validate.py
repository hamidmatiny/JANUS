"""Offline validation against the vendored CycloneDX 1.6 JSON schema (ADR-0007)."""

import hashlib
import json
from functools import cache
from importlib import resources
from typing import Any

from jsonschema import Draft7Validator
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT7

SCHEMA_DIR = "schema"
BOM_SCHEMA = "bom-1.6.schema.json"
SIDE_SCHEMAS = ("spdx.schema.json", "jsf-0.82.schema.json")

# Pinned in ADR-0007; tests re-hash the vendored files against these values.
SCHEMA_SHA256 = {
    "bom-1.6.schema.json": "18f57f7482593bad9f21b4feed09084640cbeff419d62ad5090c5ceccca5b37d",
    "spdx.schema.json": "c41917196639055e9f9670811bac23ef777732144f3ff5a2f39686f61580dbe6",
    "jsf-0.82.schema.json": "8bae002c25e723db7ee1f26afde680ae1a2b1a8f6b4b4b0fd65dc3becb090aae",
}


class CbomValidationError(ValueError):
    """The generated document does not conform to CycloneDX 1.6."""

    def __init__(self, errors: list[str]) -> None:
        self.errors = errors
        super().__init__(f"CBOM is not valid CycloneDX 1.6 ({len(errors)} errors): {errors[:3]}")


def schema_bytes(name: str) -> bytes:
    return resources.files("janus.cbom").joinpath(SCHEMA_DIR, name).read_bytes()


def schema_sha256(name: str) -> str:
    return hashlib.sha256(schema_bytes(name)).hexdigest()


@cache
def _validator() -> Draft7Validator:
    def load(name: str) -> dict[str, Any]:
        data: dict[str, Any] = json.loads(schema_bytes(name))
        return data

    registry: Registry[Any] = Registry()
    for name in SIDE_SCHEMAS:
        doc = load(name)
        resource = Resource.from_contents(doc, default_specification=DRAFT7)
        # Register under the schema's $id and the bare relative name the bom schema uses.
        registry = registry.with_resources([(doc["$id"], resource), (name, resource)])
    return Draft7Validator(load(BOM_SCHEMA), registry=registry)


def validation_errors(document: dict[str, Any]) -> list[str]:
    """Return human-readable schema errors (empty list when valid)."""
    errors = sorted(_validator().iter_errors(document), key=lambda e: list(e.absolute_path))
    return [f"{'/'.join(map(str, e.absolute_path)) or '<root>'}: {e.message}" for e in errors]


def validate_cbom(document: dict[str, Any]) -> None:
    """Raise ``CbomValidationError`` unless ``document`` is valid CycloneDX 1.6."""
    errors = validation_errors(document)
    if errors:
        raise CbomValidationError(errors)
