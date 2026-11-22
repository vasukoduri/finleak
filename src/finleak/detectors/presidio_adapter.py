"""Optional Microsoft Presidio adapter for NER-based detection (names, locations).

Install with ``pip install "finleak[presidio]"`` and a spaCy model, e.g.
``python -m spacy download en_core_web_lg``.
"""

from __future__ import annotations

from .base import Detector, EntityType, Finding

_MAP = {
    "PERSON": EntityType.PERSON,
    "LOCATION": EntityType.ADDRESS,
    "EMAIL_ADDRESS": EntityType.EMAIL,
    "PHONE_NUMBER": EntityType.PHONE,
    "CREDIT_CARD": EntityType.CREDIT_CARD,
    "US_SSN": EntityType.SSN,
    "US_BANK_NUMBER": EntityType.BANK_ACCOUNT,
    "IBAN_CODE": EntityType.IBAN,
    "DATE_TIME": EntityType.DATE_OF_BIRTH,
}


class PresidioDetector(Detector):
    name = "presidio"

    def __init__(self, entities: list[str] | None = None, min_score: float = 0.5, language: str = "en"):
        try:
            from presidio_analyzer import AnalyzerEngine
        except ImportError as exc:  # pragma: no cover - depends on optional extra
            raise ImportError('PresidioDetector needs: pip install "finleak[presidio]"') from exc
        self._engine = AnalyzerEngine()
        self.entities = entities or ["PERSON", "LOCATION"]
        self.min_score = min_score
        self.language = language

    def detect(self, text: str) -> list[Finding]:  # pragma: no cover - optional
        results = self._engine.analyze(text=text, entities=self.entities, language=self.language)
        out = []
        for r in results:
            if r.score < self.min_score:
                continue
            etype = _MAP.get(r.entity_type, r.entity_type)
            out.append(
                Finding(
                    etype,
                    text[r.start : r.end],
                    f"{self.name}:{r.entity_type.lower()}",
                    r.score,
                    start=r.start,
                    end=r.end,
                )
            )
        return out
