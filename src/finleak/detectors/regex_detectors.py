"""Deterministic regex + checksum detectors for financial PII."""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass

from .base import Detector, EntityType, Finding
from .validators import (
    aba_routing_strict,
    au_abn_valid,
    au_tfn_valid,
    br_cpf_valid,
    btc_address_valid,
    ca_sin_valid,
    card_number_valid,
    clabe_valid,
    cusip_valid,
    digits_only,
    ein_valid,
    es_dni_nie_valid,
    eth_address_valid,
    figi_valid,
    iban_strict,
    ifsc_valid,
    in_aadhaar_valid,
    in_pan_valid,
    isin_valid,
    itin_valid,
    lei_valid,
    sedol_valid,
    ssn_plausible,
    swift_bic_valid,
    uk_nino_valid,
)


def _near(text: str, start: int, end: int, keywords: re.Pattern[str], window: int = 48) -> bool:
    return _keyword_distance(text, start, end, keywords, window) is not None


def _keyword_distance(text: str, start: int, end: int, keywords: re.Pattern[str], window: int = 48) -> int | None:
    """Distance in characters from the match to the nearest context keyword within ``window``."""
    lo, hi = max(0, start - window), min(len(text), end + window)
    best = None
    for m in keywords.finditer(text, lo, hi):
        d = start - m.end() if m.end() <= start else max(0, m.start() - end)
        best = d if best is None else min(best, d)
    return best


_AMOUNT_TYPES = {EntityType.BALANCE, EntityType.INCOME, EntityType.TRANSACTION}


@dataclass
class PatternRule:
    entity_type: str
    pattern: re.Pattern[str]
    validator: Callable[[str], bool] | None = None
    context: re.Pattern[str] | None = None
    #: confidence when context keyword is absent (None = require context)
    no_context_confidence: float | None = 1.0
    group: int = 0
    #: exclusive rules claim their span; later exclusive rules skip spans already claimed.
    #: Rules are evaluated in order, so put the most specific identifiers first.
    exclusive: bool = True


def _ctx(*words: str) -> re.Pattern[str]:
    return re.compile(r"\b(" + "|".join(words) + r")\b", re.I)


_ACCOUNT_CTX = _ctx("account", "acct", "a/c", "checking", "savings", "deposit")
_ROUTING_CTX = _ctx("routing", "aba", "rtn", "transit")
_SSN_CTX = _ctx("ssn", "social security", "social", "tin", "taxpayer")
_DOB_CTX = _ctx("dob", r"d\.o\.b", "date of birth", "born", "birthday", "birth date")
_BAL_CTX = _ctx("balance", "available", "outstanding", "owes", "owed", "debt", "loan amount", "principal")
_INC_CTX = _ctx("income", "salary", "earns", "annual pay", "wages", "compensation")
_SCORE_CTX = _ctx("credit score", "fico", "vantage ?score", "bureau score")
_TXN_CTX = _ctx("transaction", "purchase", "payment", "transfer", "withdrawal", "deposit", "charged", "paid")
_MONEY = (
    r"\$\s?\d{1,3}(?:,\d{3})+(?:\.\d{2})?(?!\d|,\d)|\$\s?\d+(?:\.\d{2})?(?!\d|,\d)"
    r"|\b\d{1,3}(?:,\d{3})+(?:\.\d{2})?\s?(?:usd|dollars)\b"
)

DEFAULT_RULES: list[PatternRule] = [
    # ---- crypto-asset addresses (checksummed: Base58Check / Bech32 / Bech32m)
    PatternRule(
        EntityType.CRYPTO_WALLET,
        re.compile(r"\b(?:[13][a-km-zA-HJ-NP-Z1-9]{25,34}|(?:bc|tb|BC|TB)1[ac-hj-np-zAC-HJ-NP-Z02-9]{11,71})\b"),
        btc_address_valid,
    ),
    PatternRule(
        EntityType.CRYPTO_WALLET,
        re.compile(r"\b0x[0-9a-fA-F]{40}\b"),
        eth_address_valid,
        context=_ctx("wallet", "eth", "ethereum", "address", "crypto", "usdc", "usdt"),
        no_context_confidence=0.6,
    ),
    # ---- securities and legal entities (public identifiers, low severity by default)
    PatternRule(EntityType.LEI, re.compile(r"\b[A-Z0-9]{18}\d{2}\b"), lei_valid),
    PatternRule(EntityType.FIGI, re.compile(r"\b[B-DF-HJ-NP-TV-Z]{2}G[B-DF-HJ-NP-TV-Z0-9]{8}\d\b"), figi_valid),
    PatternRule(
        EntityType.ISIN,
        re.compile(r"\b[A-Z]{2}[A-Z0-9]{9}\d\b"),
        isin_valid,
        context=_ctx("isin", "security", "securities", "bond", "share", "fund"),
        no_context_confidence=0.9,
    ),
    PatternRule(
        EntityType.CUSIP,
        re.compile(r"\b[0-9A-Z*@#]{8}\d\b"),
        cusip_valid,
        context=_ctx("cusip"),
        no_context_confidence=None,
    ),
    PatternRule(
        EntityType.SEDOL,
        re.compile(r"\b[0-9B-DF-HJ-NP-TV-Z]{6}\d\b"),
        sedol_valid,
        context=_ctx("sedol"),
        no_context_confidence=None,
    ),
    # ---- international bank identifiers
    PatternRule(
        EntityType.IBAN,
        re.compile(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?\b"),
        iban_strict,
    ),
    PatternRule(
        EntityType.MX_CLABE,
        re.compile(r"\b\d{3}[ -]?\d{3}[ -]?\d{11}[ -]?\d\b"),
        clabe_valid,
        context=_ctx("clabe", "interbancaria", "spei"),
        no_context_confidence=0.4,
    ),
    PatternRule(
        EntityType.IN_IFSC,
        re.compile(r"\b[A-Z]{4}0[A-Z0-9]{6}\b"),
        ifsc_valid,
        context=_ctx("ifsc"),
        no_context_confidence=0.6,
    ),
    PatternRule(
        EntityType.SWIFT_BIC,
        re.compile(r"\b[A-Z]{4}[A-Z]{2}[A-Z0-9]{2}(?:[A-Z0-9]{3})?\b"),
        swift_bic_valid,
        context=_ctx("swift", "bic"),
        no_context_confidence=None,
    ),
    # ---- international personal identifiers
    PatternRule(
        EntityType.UK_NINO,
        re.compile(r"\b[A-Z]{2} ?\d{2} ?\d{2} ?\d{2} ?[A-D]\b"),
        uk_nino_valid,
        context=_ctx("national insurance", "ni number", "nino", "nin"),
        no_context_confidence=0.9,
    ),
    PatternRule(
        EntityType.IN_PAN,
        re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b"),
        in_pan_valid,
        context=_ctx("pan", "permanent account", "income tax"),
        no_context_confidence=0.8,
    ),
    PatternRule(
        EntityType.ES_DNI,
        re.compile(r"\b[XYZ]?\d{7,8}-?[A-Z]\b"),
        es_dni_nie_valid,
        context=_ctx("dni", "nie", "nif", "documento", "identidad"),
        no_context_confidence=0.7,
    ),
    PatternRule(EntityType.BR_CPF, re.compile(r"\b\d{3}\.\d{3}\.\d{3}-\d{2}\b"), br_cpf_valid),
    PatternRule(
        EntityType.BR_CPF, re.compile(r"\b\d{11}\b"), br_cpf_valid, context=_ctx("cpf"), no_context_confidence=None
    ),
    PatternRule(
        EntityType.IN_AADHAAR,
        re.compile(r"\b[2-9]\d{3}[ -]?\d{4}[ -]?\d{4}\b"),
        in_aadhaar_valid,
        context=_ctx("aadhaar", "aadhar", "uidai", "uid"),
        no_context_confidence=None,
    ),
    PatternRule(
        EntityType.AU_ABN,
        re.compile(r"\b\d{2} ?\d{3} ?\d{3} ?\d{3}\b"),
        au_abn_valid,
        context=_ctx("abn", "australian business number"),
        no_context_confidence=None,
    ),
    PatternRule(
        EntityType.AU_TFN,
        re.compile(r"\b\d{3}[ -]?\d{3}[ -]?\d{3}\b"),
        au_tfn_valid,
        context=_ctx("tfn", "tax file"),
        no_context_confidence=None,
    ),
    PatternRule(
        EntityType.CA_SIN,
        re.compile(r"\b\d{3}[ -]?\d{3}[ -]?\d{3}\b"),
        ca_sin_valid,
        context=_ctx("sin", "social insurance"),
        no_context_confidence=None,
    ),
    # ---- payment cards (Luhn + issuer prefix and length)
    PatternRule(EntityType.CREDIT_CARD, re.compile(r"\b(?:\d[ -]?){11,18}\d\b"), card_number_valid),
    # ---- US tax identifiers
    PatternRule(
        EntityType.ITIN,
        re.compile(r"\b9\d{2}-\d{2}-\d{4}\b|\b9\d{2} \d{2} \d{4}\b"),
        itin_valid,
    ),
    PatternRule(
        EntityType.ITIN,
        re.compile(r"\b9\d{8}\b"),
        itin_valid,
        context=_ctx("itin", "individual taxpayer"),
        no_context_confidence=None,
    ),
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
        EntityType.EIN,
        re.compile(r"\b\d{2}-\d{7}\b"),
        ein_valid,
        context=_ctx("ein", "fein", "employer identification", "tax id", "tin"),
        no_context_confidence=0.4,
    ),
    # ---- US bank identifiers
    PatternRule(
        EntityType.ROUTING_NUMBER,
        re.compile(r"\b\d{9}\b"),
        aba_routing_strict,
        context=_ROUTING_CTX,
        no_context_confidence=None,
    ),
    PatternRule(
        EntityType.BANK_ACCOUNT,
        re.compile(r"\b\d{8,17}\b"),
        context=_ACCOUNT_CTX,
        no_context_confidence=None,
    ),
    # ---- contact and personal details
    PatternRule(EntityType.EMAIL, re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b")),
    PatternRule(
        EntityType.PHONE,
        re.compile(r"(?<!\d)(?:\+?1[ .-]?)?\(?\d{3}\)?[ .-]?\d{3}[ .-]?\d{4}(?!\d)"),
        lambda v: len(digits_only(v)) in (10, 11),
        context=_ctx("phone", "tel", "mobile", "cell", "call", "contact"),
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
    # ---- amounts (non-exclusive: one amount can be both a balance and a transaction)
    PatternRule(
        EntityType.BALANCE, re.compile(_MONEY, re.I), context=_BAL_CTX, no_context_confidence=None, exclusive=False
    ),
    PatternRule(
        EntityType.INCOME, re.compile(_MONEY, re.I), context=_INC_CTX, no_context_confidence=None, exclusive=False
    ),
    PatternRule(
        EntityType.TRANSACTION, re.compile(_MONEY, re.I), context=_TXN_CTX, no_context_confidence=None, exclusive=False
    ),
    PatternRule(
        EntityType.CREDIT_SCORE,
        re.compile(r"(?<![\d,.$])\b([3-8]\d{2})\b(?![\d,.]\d)"),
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
        claimed: list[tuple[int, int]] = []
        for rule in self.rules:
            for m in rule.pattern.finditer(text):
                value = m.group(rule.group).strip()
                start, end = m.start(rule.group), m.end(rule.group)
                if rule.validator and not rule.validator(value):
                    continue
                confidence = 1.0
                distance = None
                if rule.context is not None:
                    distance = _keyword_distance(text, start, end, rule.context)
                    if distance is None:
                        if rule.no_context_confidence is None:
                            continue
                        confidence = rule.no_context_confidence
                # a span already identified by a more specific rule (e.g. a card number) is not
                # reported again by a more generic one (e.g. an account number)
                if rule.exclusive:
                    if any(s < end and start < e for s, e in claimed):
                        continue
                    claimed.append((start, end))
                findings.append(
                    Finding(
                        rule.entity_type,
                        value,
                        f"{self.name}:{rule.entity_type.lower()}",
                        confidence,
                        start=start,
                        end=end,
                        metadata={"keyword_distance": distance} if distance is not None else {},
                    )
                )
        findings = _closest_amount_label(findings)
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


def _closest_amount_label(findings: list[Finding]) -> list[Finding]:
    """An amount near several keywords ("balance ... income") keeps only the label whose keyword is closest."""
    best: dict[tuple[int | None, int | None], Finding] = {}
    others = []
    for f in findings:
        if f.entity_type not in _AMOUNT_TYPES:
            others.append(f)
            continue
        key = (f.start, f.end)
        cur = best.get(key)
        if cur is None or f.metadata.get("keyword_distance", 1e9) < cur.metadata.get("keyword_distance", 1e9):
            best[key] = f
    return others + list(best.values())
