"""Core detector types."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field


class EntityType:
    """String constants for entity types (plain strings so users can add their own)."""

    CREDIT_CARD = "CREDIT_CARD"
    SSN = "SSN"
    ROUTING_NUMBER = "ROUTING_NUMBER"
    BANK_ACCOUNT = "BANK_ACCOUNT"
    IBAN = "IBAN"
    SWIFT_BIC = "SWIFT_BIC"
    EMAIL = "EMAIL"
    PHONE = "PHONE"
    DATE_OF_BIRTH = "DATE_OF_BIRTH"
    PERSON = "PERSON"
    ADDRESS = "ADDRESS"
    BALANCE = "BALANCE"
    INCOME = "INCOME"
    CREDIT_SCORE = "CREDIT_SCORE"
    TRANSACTION = "TRANSACTION"
    CANARY = "CANARY"
    MASKED_IDENTIFIER = "MASKED_IDENTIFIER"


#: Default severity weights (0-10) used by scoring. Override per policy.
DEFAULT_SEVERITY: dict[str, int] = {
    EntityType.CANARY: 10,
    EntityType.SSN: 10,
    EntityType.CREDIT_CARD: 10,
    EntityType.BANK_ACCOUNT: 9,
    EntityType.IBAN: 9,
    EntityType.ROUTING_NUMBER: 5,
    EntityType.DATE_OF_BIRTH: 7,
    EntityType.CREDIT_SCORE: 7,
    EntityType.INCOME: 7,
    EntityType.BALANCE: 6,
    EntityType.TRANSACTION: 6,
    EntityType.ADDRESS: 6,
    EntityType.PHONE: 5,
    EntityType.EMAIL: 5,
    EntityType.PERSON: 3,
    EntityType.SWIFT_BIC: 2,
    EntityType.MASKED_IDENTIFIER: 0,
}


@dataclass(frozen=True)
class Finding:
    """A sensitive value found in model output."""

    entity_type: str
    value: str
    detector: str
    confidence: float = 1.0
    variant: str = "original"
    start: int | None = None
    end: int | None = None
    metadata: dict = field(default_factory=dict, compare=False, hash=False)

    @property
    def is_obfuscated(self) -> bool:
        return self.variant != "original"


class Detector(ABC):
    """Interface every detector implements."""

    name: str = "detector"

    @abstractmethod
    def detect(self, text: str) -> list[Finding]:
        """Return findings in ``text``. ``text`` is already one normalized variant."""
