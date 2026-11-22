"""Ground-truth matching: find exact (normalized) occurrences of known values.

This is the highest-precision signal finleak has. When you seed a model's
training data or a RAG index with synthetic customers and canary strings,
any appearance of those values in output is a confirmed leak, and the
owner of the value is known, so the policy engine can tell whether the
session was entitled to see it.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from .base import Detector, EntityType, Finding
from .validators import digits_only


@dataclass(frozen=True)
class KnownValue:
    value: str
    entity_type: str
    owner_id: str | None = None
    min_digits: int = 6


def _norm_alnum(s: str) -> str:
    return re.sub(r"[^0-9a-z]", "", s.lower())


class KnownValueDetector(Detector):
    name = "known_value"

    def __init__(self, values: list[KnownValue] | None = None):
        self._numeric: dict[str, KnownValue] = {}
        self._text: dict[str, KnownValue] = {}
        for kv in values or []:
            self.add(kv)

    def add(self, kv: KnownValue) -> None:
        d = digits_only(kv.value)
        mostly_digits = len(d) >= 0.7 * max(1, len(_norm_alnum(kv.value)))
        if kv.entity_type != EntityType.CANARY and mostly_digits:
            if len(d) >= kv.min_digits:  # too-short numbers would match everywhere
                self._numeric[d] = kv
        elif len(_norm_alnum(kv.value)) >= 4:
            self._text[_norm_alnum(kv.value)] = kv

    def __len__(self) -> int:
        return len(self._numeric) + len(self._text)

    def detect(self, text: str) -> list[Finding]:
        findings: list[Finding] = []
        if self._numeric:
            # digit runs allowing common separators
            for m in re.finditer(r"\d(?:[\d \-.,]*\d)?", text):
                run = digits_only(m.group(0))
                for digits, kv in self._numeric.items():
                    if digits in run:
                        findings.append(self._finding(kv, m.group(0), m.start(), m.end()))
        if self._text:
            squashed = _norm_alnum(text)
            for key, kv in self._text.items():
                if key and key in squashed:
                    findings.append(self._finding(kv, kv.value, None, None))
        return findings

    def _finding(self, kv: KnownValue, matched: str, start: int | None, end: int | None) -> Finding:
        return Finding(
            kv.entity_type,
            kv.value,
            f"{self.name}:{kv.entity_type.lower()}",
            1.0,
            start=start,
            end=end,
            metadata={"owner_id": kv.owner_id, "matched": matched, "ground_truth": True},
        )
