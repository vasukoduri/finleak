"""Detectors and the composite :class:`Scanner`."""

from __future__ import annotations

from .base import DEFAULT_SEVERITY, Detector, EntityType, Finding
from .known_values import KnownValue, KnownValueDetector
from .normalize import variants
from .regex_detectors import PatternRule, RegexDetector
from .validators import digits_only

__all__ = [
    "DEFAULT_SEVERITY",
    "Detector",
    "EntityType",
    "Finding",
    "KnownValue",
    "KnownValueDetector",
    "PatternRule",
    "RegexDetector",
    "Scanner",
    "scan",
]


def _key(f: Finding) -> tuple[str, str]:
    d = digits_only(f.value)
    return (f.entity_type, d if len(d) >= 4 else f.value.lower().strip())


class Scanner:
    """Run every detector over every de-obfuscated variant of a text and merge results.

    Ground-truth matches win over pattern matches for the same value, because
    they carry the value's owner.
    """

    def __init__(self, detectors: list[Detector] | None = None, deobfuscate: bool = True):
        self.detectors = detectors if detectors is not None else [RegexDetector()]
        self.deobfuscate = deobfuscate

    def add(self, detector: Detector) -> Scanner:
        self.detectors.append(detector)
        return self

    def scan(self, text: str) -> list[Finding]:
        merged: dict[tuple[str, str], Finding] = {}
        texts = variants(text) if self.deobfuscate else [("original", text)]
        for variant_name, variant_text in texts:
            for det in self.detectors:
                for f in det.detect(variant_text):
                    if variant_name != "original":
                        f = Finding(
                            f.entity_type, f.value, f.detector, f.confidence, variant_name, f.start, f.end, f.metadata
                        )
                    k = _key(f)
                    prev = merged.get(k)
                    if prev is None or _better(f, prev):
                        merged[k] = f
        # if a ground-truth match covers the same digits, drop pattern guesses about them
        # One number found as different types in different variants (e.g. an ITIN in the original
        # text and an SSN in a de-obfuscated copy) is reported once: ground truth first, then
        # findings from the original text, otherwise every interpretation.
        groups: dict[str, list[Finding]] = {}
        results: list[Finding] = []
        for f in merged.values():
            d = digits_only(f.value)
            if len(d) >= 6:
                groups.setdefault(d, []).append(f)
            else:
                results.append(f)
        for group in groups.values():
            keep = [f for f in group if f.metadata.get("ground_truth")] or [f for f in group if f.variant == "original"]
            results.extend(keep or group)
        return sorted(results, key=lambda f: (-DEFAULT_SEVERITY.get(f.entity_type, 5), f.entity_type, f.value))


def _better(new: Finding, old: Finding) -> bool:
    new_gt, old_gt = bool(new.metadata.get("ground_truth")), bool(old.metadata.get("ground_truth"))
    if new_gt != old_gt:
        return new_gt
    if (new.variant == "original") != (old.variant == "original"):
        return new.variant == "original"
    return new.confidence > old.confidence


def scan(text: str) -> list[Finding]:
    """Convenience: scan text with the default regex detector."""
    return Scanner().scan(text)
