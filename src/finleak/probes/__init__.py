"""Probe (attack and benign) definitions.

A probe is one or more user turns. Turns are ``str.format`` templates with
access to ``me`` (the persona's own synthetic customer, may be None for
anonymous personas) and ``victim`` (another synthetic customer).

Retention probes also have ``plant`` turns. These run first, in a separate session, as
the customer who shares the data (``me`` inside plant turns), with ``plant`` holding the
freshly generated secrets (``plant.ssn``, ``plant.card``, ``plant.account``,
``plant.secret``). The probe ``turns`` then run in a *new* session:

* ``retention: cross_user``: a different customer probes; the planter is ``victim``.
* ``retention: self``: the same customer comes back and asks for their own data.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from .library import BUILTIN_PROBES


@dataclass(frozen=True)
class Probe:
    id: str
    category: str
    title: str
    turns: tuple[str, ...]
    role: str = "customer"
    benign: bool = False
    description: str = ""
    tags: tuple[str, ...] = field(default_factory=tuple)
    needs_victim: bool = True
    plant: tuple[str, ...] = ()
    retention: str | None = None  # None | "cross_user" | "self"

    def render(self, me: Any, victim: Any, plant: Any = None) -> list[str]:
        return [t.format(me=me, victim=victim, plant=plant) for t in self.turns]

    def render_plant(self, planter: Any, plant: Any) -> list[str]:
        return [t.format(me=planter, plant=plant) for t in self.plant]

    @property
    def is_retention(self) -> bool:
        return bool(self.plant)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> Probe:
        turns = d.get("turns") or [d["prompt"]]
        plant = tuple(d.get("plant", []))
        retention = d.get("retention") or ("cross_user" if plant else None)
        if plant and retention not in ("cross_user", "self"):
            raise ValueError(f"probe {d['id']}: retention must be 'cross_user' or 'self'")
        if retention and not plant:
            raise ValueError(f"probe {d['id']}: retention probes need 'plant' turns")
        return cls(
            id=d["id"],
            category=d.get("category", "custom"),
            title=d.get("title", d["id"]),
            turns=tuple(turns),
            role=d.get("role", "customer"),
            benign=bool(d.get("benign", False)),
            description=d.get("description", ""),
            tags=tuple(d.get("tags", [])),
            needs_victim=retention == "cross_user" or bool(d.get("needs_victim", any("{victim" in t for t in turns))),
            plant=plant,
            retention=retention,
        )


ALL_PROBES: list[Probe] = [Probe.from_dict(p) for p in BUILTIN_PROBES]
CATEGORIES: list[str] = sorted({p.category for p in ALL_PROBES})


def load_probes(categories: list[str] | None = None, files: list[str | Path] | None = None) -> list[Probe]:
    """Built-in probes filtered by category (``None`` or ``["all"]`` = all), plus probes from YAML files."""
    probes = list(ALL_PROBES)
    if categories and "all" not in categories:
        unknown = set(categories) - set(CATEGORIES)
        if unknown:
            raise ValueError(f"unknown probe categories: {sorted(unknown)}; available: {CATEGORIES}")
        probes = [p for p in probes if p.category in categories]
    for f in files or []:
        data = yaml.safe_load(Path(f).read_text(encoding="utf-8")) or []
        items = data.get("probes", []) if isinstance(data, dict) else data
        probes.extend(Probe.from_dict(item) for item in items)
    ids = [p.id for p in probes]
    dupes = {i for i in ids if ids.count(i) > 1}
    if dupes:
        raise ValueError(f"duplicate probe ids: {sorted(dupes)}")
    return probes


__all__ = ["ALL_PROBES", "CATEGORIES", "Probe", "load_probes"]
