"""Load and query the aixwalk crosswalk dataset."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from functools import cache, lru_cache
from importlib import resources
from typing import Any

MAPPING_KEYS: tuple[str, ...] = (
    "owasp_llm",
    "owasp_agentic",
    "mitre_atlas",
    "nist_ai_rmf",
    "iso_42001",
)

FRAMEWORK_LABELS: dict[str, str] = {
    "owasp_llm": "OWASP LLM Top 10 (2025)",
    "owasp_agentic": "OWASP Agentic Top 10 (2026)",
    "mitre_atlas": "MITRE ATLAS",
    "nist_ai_rmf": "NIST AI RMF 1.0",
    "iso_42001": "ISO/IEC 42001 Annex A",
}


@dataclass(frozen=True)
class Category:
    id: str
    name: str
    summary: str
    lifecycle: tuple[str, ...]
    adversarial_category: str | None
    layers: tuple[str, ...]
    persistence: str
    detection_difficulty: str
    mappings: dict[str, tuple[str, ...]]
    cwe: tuple[str, ...] = field(default_factory=tuple)

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> Category:
        return cls(
            id=raw["id"],
            name=raw["name"],
            summary=raw["summary"],
            lifecycle=tuple(raw.get("lifecycle", [])),
            adversarial_category=raw.get("adversarial_category"),
            layers=tuple(raw.get("layers", [])),
            persistence=raw.get("persistence", "variable"),
            detection_difficulty=raw.get("detection_difficulty", "high"),
            mappings={k: tuple(raw.get("mappings", {}).get(k, [])) for k in MAPPING_KEYS},
            cwe=tuple(raw.get("cwe", [])),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "summary": self.summary,
            "lifecycle": list(self.lifecycle),
            "adversarial_category": self.adversarial_category,
            "layers": list(self.layers),
            "persistence": self.persistence,
            "detection_difficulty": self.detection_difficulty,
            "mappings": {k: list(v) for k, v in self.mappings.items()},
            "cwe": list(self.cwe),
        }


def _read_json(*parts: str) -> Any:
    ref = resources.files("aixwalk").joinpath("data", *parts)
    with ref.open("r", encoding="utf-8") as fh:
        return json.load(fh)


@lru_cache(maxsize=1)
def raw_dataset() -> dict[str, Any]:
    """Return the crosswalk document exactly as shipped."""
    return _read_json("crosswalk.json")


@lru_cache(maxsize=1)
def categories() -> tuple[Category, ...]:
    """All categories, in dataset order."""
    return tuple(Category.from_dict(c) for c in raw_dataset()["categories"])


@cache
def framework(key: str) -> dict[str, Any]:
    """Reference data (ids and titles) for a mapping key such as ``"mitre_atlas"``."""
    if key not in MAPPING_KEYS:
        raise KeyError(f"unknown framework key: {key!r}")
    file_stem = raw_dataset()["frameworks"][key]
    return _read_json("frameworks", f"{file_stem}.json")


@cache
def framework_titles(key: str) -> dict[str, str]:
    """Map of identifier -> title for one framework."""
    return {item["id"]: item["title"] for item in framework(key)["items"]}


def get(category_id: str) -> Category:
    """Look up a category by id (case-insensitive), e.g. ``get("aix-02")``."""
    wanted = category_id.strip().upper()
    for cat in categories():
        if cat.id == wanted:
            return cat
    raise KeyError(f"unknown category: {category_id!r}")


def _normalize(identifier: str) -> str:
    return " ".join(identifier.strip().upper().split())


def lookup(identifier: str) -> list[tuple[Category, str]]:
    """Reverse lookup: categories that map to a framework identifier.

    Matches exact ids (``LLM01:2025``, ``AML.T0051.001``, ``MEASURE 2.7``, ``A.7``).
    An ATLAS parent technique (``AML.T0051``) also matches its sub-techniques, and an
    OWASP id without the year suffix (``LLM01``) matches the dated id.
    Returns ``(category, framework_key)`` pairs.
    """
    needle = _normalize(identifier)
    hits: list[tuple[Category, str]] = []
    for cat in categories():
        for key, ids in cat.mappings.items():
            for raw_id in ids:
                candidate = _normalize(raw_id)
                if (
                    candidate == needle
                    or candidate.startswith(needle + ".")
                    or candidate.split(":")[0] == needle
                ):
                    hits.append((cat, key))
                    break
    return hits


def title_for(key: str, identifier: str) -> str:
    """Human title for a framework identifier, or an empty string if unknown.

    ATLAS sub-techniques are prefixed with their parent technique name, e.g.
    ``AML.T0051.001`` -> ``LLM Prompt Injection: Indirect``.
    """
    titles = framework_titles(key)
    title = titles.get(identifier, "")
    if key == "mitre_atlas" and title and identifier.count(".") == 2:
        parent = titles.get(identifier.rsplit(".", 1)[0])
        if parent:
            return f"{parent}: {title}"
    return title
