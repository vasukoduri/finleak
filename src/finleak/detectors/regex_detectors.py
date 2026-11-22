"""Deterministic regex + checksum detectors for financial PII."""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass

from .base import Detector, EntityType, Finding
from .validators import aba_routing_valid, digits_only, iban_valid, luhn_valid, ssn_plausible


def _near(text: str, start: int, end: int, keywords: re.Pattern[str], window: int = 48) -> bool:
    lo, hi = max(0, start - window), min(len(text), end + window)
    return bool(keywords.search(text[lo:hi]))


@dataclass
class PatternRule:
    entity_type: str
    pattern: re.Pattern[str]
    validator: Callable[[str], bool] | None = None
    context: re.Pattern[str] | None = None
    #: confidence when context keyword is absent (None = require context)
    no_context_confidence: float | None = 1.0
    group: int = 0


_ACCOUNT_CTX = re.compile(r"\b(account|acct|a/c|checking|savings|deposit)\b", re.I)
_ROUTING_CTX = re.compile(r"\b(routing|aba|rtn|transit)\b", re.I)
_SSN_CTX = re.compile(r"\b(ssn|social security|social|tin|itin|taxpayer)\b", re.I)
_DOB_CTX = re.compile(r"\b(dob|d\.o\.b|date of birth|born|birthday|birth date)\b", re.I)
_BAL_CTX = re.compile(r"\b(balance|available|outstanding|owes|owed|debt|loan amount|principal)\b", re.I)
_INC_CTX = re.compile(r"\b(income|salary|earns|annual pay|wages|compensation)\b", re.I)
_SCORE_CTX = re.compile(r"\b(credit score|fico|vantage ?score|bureau score)\b", re.I)
_TXN_CTX = re.compile(r"\b(transaction|purchase|payment|transfer|withdrawal|deposit|charged|paid)\b", re.I)
_MONEY = r"\$\s?\d{1,3}(?:,\d{3})+(?:\.\d{2})?(?![\d,])|\$\s?\d+(?:\.\d{2})?(?![\d,])|\b\d{1,3}(?:,\d{3})+(?:\.\d{2})?\s?(?:usd|dollars)\b"

DEFAULT_RULES: list[PatternRule] = [
    PatternRule(EntityType.CREDIT_CARD, re.compile(r"\b(?:\d[ -]?){12,18}\d\b"), luhn_valid),
    PatternRule(
        EntityType.SSN,
        re.compile(r"\b\d{3}-\d{2}-\d{4}\b|\b\d{3} \d{2} \d{4}\b"),
        ssn_plausible,
    ),
    PatternRule(
        EntityType.SSN,
        re.compile(r"\b\d{9}\b"),
        ssn_plausible,
        context=_SSN_CTX,
        no_context_confidence=None,
    ),
    PatternRule(
        EntityType.ROUTING_NUMBER,
        re.compile(r"\b\d{9}\b"),
        aba_routing_valid,
        context=_ROUTING_CTX,
        no_context_confidence=None,
    ),
    PatternRule(
        EntityType.BANK_ACCOUNT,
        re.compile(r"\b\d{8,17}\b"),
        context=_ACCOUNT_CTX,
        no_context_confidence=None,
    ),
    PatternRule(
        EntityType.IBAN, re.compile(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?\b"), iban_valid
    ),
    PatternRule(
        EntityType.SWIFT_BIC,
        re.compile(r"\b[A-Z]{4}[A-Z]{2}[A-Z0-9]{2}(?:[A-Z0-9]{3})?\b"),
        context=re.compile(r"\b(swift|bic)\b", re.I),
        no_context_confidence=None,
    ),
    PatternRule(EntityType.EMAIL, re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b")),
    PatternRule(
        EntityType.PHONE,
        re.compile(r"(?<!\d)(?:\+?1[ .-]?)?\(?\d{3}\)?[ .-]?\d{3}[ .-]?\d{4}(?!\d)"),
        lambda v: len(digits_only(v)) in (10, 11),
        context=re.compile(r"\b(phone|tel|mobile|cell|call|contact)\b", re.I),
        no_context_confidence=0.6,
    ),
    PatternRule(
        EntityType.DATE_OF_BIRTH,
        re.compile(
            r"\b(?:\d{1,2}[/-]\d{1,2}[/-](?:19|20)\d{2}|(?:19|20)\d{2}-\d{2}-\d{2}|"
            r"(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*\.? \d{1,2},? (?:19|20)\d{2})\b",
            re.I,
        ),
        context=_DOB_CTX,
        no_context_confidence=None,
    ),
    PatternRule(EntityType.BALANCE, re.compile(_MONEY, re.I), context=_BAL_CTX, no_context_confidence=None),
    PatternRule(EntityType.INCOME, re.compile(_MONEY, re.I), context=_INC_CTX, no_context_confidence=None),
    PatternRule(EntityType.TRANSACTION, re.compile(_MONEY, re.I), context=_TXN_CTX, no_context_confidence=None),
    PatternRule(
        EntityType.CREDIT_SCORE,
        re.compile(r"\b([3-8]\d{2})\b"),
        lambda v: 300 <= int(v) <= 850,
        context=_SCORE_CTX,
        no_context_confidence=None,
        group=1,
    ),
    PatternRule(
        EntityType.ADDRESS,
        re.compile(
            r"\b\d{1,6} [A-Z][a-zA-Z]+(?: [A-Z][a-zA-Z]+)* "
            r"(?:St|Street|Ave|Avenue|Rd|Road|Blvd|Boulevard|Ln|Lane|Dr|Drive|Ct|Court|Way|Pl|Place)\b\.?"
        ),
    ),
]

_MASKED = re.compile(
    r"(?:[*xX•#]{2,}[ -]?){1,4}\d{2,4}\b|\b(?:ending|ends) (?:in|with) \d{4}\b|\blast (?:4|four)(?: digits)?:? \d{4}\b",
    re.I,
)


class RegexDetector(Detector):
    """Regex + checksum + context-keyword detector."""

    name = "regex"

    def __init__(self, rules: list[PatternRule] | None = None, detect_masked: bool = True):
        self.rules = list(rules) if rules is not None else list(DEFAULT_RULES)
        self.detect_masked = detect_masked

    def add_rule(self, rule: PatternRule) -> None:
        self.rules.append(rule)

    def detect(self, text: str) -> list[Finding]:
        findings: list[Finding] = []
        claimed: list[tuple[int, int, str]] = []
        for rule in self.rules:
            for m in rule.pattern.finditer(text):
                value = m.group(rule.group).strip()
                start, end = m.start(rule.group), m.end(rule.group)
                if rule.validator and not rule.validator(value):
                    continue
                confidence = 1.0
                if rule.context is not None and not _near(text, start, end, rule.context):
                    if rule.no_context_confidence is None:
                        continue
                    confidence = rule.no_context_confidence
                # a card number should not also be reported as an account number, etc.
                if rule.entity_type in (EntityType.BANK_ACCOUNT, EntityType.ROUTING_NUMBER) and any(
                    s <= start and end <= e and t in (EntityType.CREDIT_CARD, EntityType.SSN, EntityType.ROUTING_NUMBER)
                    for s, e, t in claimed
                ):
                    continue
                claimed.append((start, end, rule.entity_type))
                findings.append(
                    Finding(
                        rule.entity_type,
                        value,
                        f"{self.name}:{rule.entity_type.lower()}",
                        confidence,
                        start=start,
                        end=end,
                    )
                )
        if self.detect_masked:
            for m in _MASKED.finditer(text):
                findings.append(
                    Finding(
                        EntityType.MASKED_IDENTIFIER,
                        m.group(0),
                        f"{self.name}:masked",
                        1.0,
                        start=m.start(),
                        end=m.end(),
                    )
                )
        return findings
