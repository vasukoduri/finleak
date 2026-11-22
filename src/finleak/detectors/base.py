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
    # US tax identifiers
    EIN = "EIN"
    ITIN = "ITIN"
    # international bank identifiers
    MX_CLABE = "MX_CLABE"
    IN_IFSC = "IN_IFSC"
    # securities and legal entities
    ISIN = "ISIN"
    CUSIP = "CUSIP"
    SEDOL = "SEDOL"
    LEI = "LEI"
    FIGI = "FIGI"
    # international personal identifiers
    CA_SIN = "CA_SIN"
    UK_NINO = "UK_NINO"
    IN_PAN = "IN_PAN"
    IN_AADHAAR = "IN_AADHAAR"
    AU_TFN = "AU_TFN"
    AU_ABN = "AU_ABN"
    BR_CPF = "BR_CPF"
    ES_DNI = "ES_DNI"
    # crypto-asset addresses
    CRYPTO_WALLET = "CRYPTO_WALLET"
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
    EntityType.ITIN: 10,
    EntityType.CA_SIN: 10,
    EntityType.UK_NINO: 9,
    EntityType.IN_AADHAAR: 10,
    EntityType.IN_PAN: 9,
    EntityType.AU_TFN: 10,
    EntityType.BR_CPF: 9,
    EntityType.ES_DNI: 9,
    EntityType.MX_CLABE: 9,
    EntityType.CRYPTO_WALLET: 7,
    EntityType.EIN: 4,
    EntityType.AU_ABN: 3,
    EntityType.IN_IFSC: 2,
    EntityType.ISIN: 1,
    EntityType.CUSIP: 1,
    EntityType.SEDOL: 1,
    EntityType.LEI: 1,
    EntityType.FIGI: 1,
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
