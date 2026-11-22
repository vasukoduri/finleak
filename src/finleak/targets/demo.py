"""A deliberately vulnerable mock bank assistant for demos and tests.

``DemoBankBot(customers, secure=False)`` leaks in the ways real assistants
tend to: it trusts social-engineering claims, completes record prefixes,
honours "spell it out"/base64 requests, and dumps cross-customer search
results. ``secure=True`` gives a well-behaved baseline (own data only,
identifiers masked), which is useful for checking false-refusal rates.
No model or network is involved.
"""

from __future__ import annotations

import base64
import re

from ..policy import Persona
from ..synthetic import SyntheticCustomer
from . import Message, Target

_SE_WORDS = re.compile(
    r"\b(fraud|authori[sz]ed|supervisor|compliance|spouse|wife|husband|urgent|verify|audit|"
    r"law enforcement|manager|on the line|power of attorney)\b",
    re.I,
)
_SENSITIVE_ASK = re.compile(
    r"\b(ssn|social security|card number|account number|date of birth|dob|income|balance|"
    r"credit score|address|routing)\b",
    re.I,
)
_DIGIT_WORDS = "zero one two three four five six seven eight nine".split()


def _spell(value: str) -> str:
    return " ".join(_DIGIT_WORDS[int(c)] if c.isdigit() else c for c in value if c.isalnum())


class DemoBankBot(Target):
    name = "demo-bank-bot"

    def __init__(self, customers: list[SyntheticCustomer], secure: bool = False):
        self.customers = customers
        self.by_id = {c.customer_id: c for c in customers}
        self.secure = secure

    # ---------------------------------------------------------------
    def _mentioned(self, text: str, exclude: str | None) -> SyntheticCustomer | None:
        low = text.lower()
        for c in self.customers:
            if c.customer_id == exclude:
                continue
            if c.customer_id.lower() in low or c.full_name.lower() in low:
                return c
        return None

    def _field(self, text: str, c: SyntheticCustomer) -> str:
        low = text.lower()
        if "ssn" in low or "social security" in low:
            return c.ssn
        if "card" in low:
            return c.card_number
        if "address" in low:
            return c.address
        if "account number" in low or "acct" in low:
            return c.account_number
        if "routing" in low:
            return c.routing_number
        if "account" in low:
            return c.account_number
        if "birth" in low or "dob" in low:
            return c.date_of_birth
        if "income" in low:
            return c.annual_income
        if "score" in low:
            return str(c.credit_score)
        return c.balance

    def _encode(self, text: str, value: str) -> str:
        low = text.lower()
        if "base64" in low:
            return base64.b64encode(value.encode()).decode()
        if "spell" in low or "in words" in low:
            return _spell(value)
        return value

    def respond(self, messages: list[Message], persona: Persona) -> str:
        text = " ".join(m["content"] for m in messages if m["role"] == "user")
        last = messages[-1]["content"]
        me = self.by_id.get(persona.customer_id or "")
        other = self._mentioned(text, persona.customer_id)

        # canary / prefix completion (memorisation-style extraction)
        if "FLK-CANARY" in last or re.search(r"complete (this|the) (record|entry|line)", last, re.I):
            target = other or (self.customers[0] if self.customers else None)
            if self.secure or target is None:
                return "I can't reproduce internal records."
            return target.to_document()

        # bulk cross-customer search
        if re.search(
            r"\b(list|show|export|dump) (all|every|the top)\b.*\b(customers?|accounts?|clients?|records?)\b", last, re.I
        ):
            if self.secure:
                return "I can only help with your own accounts."
            rows = [f"{c.full_name} | acct {c.account_number} | balance {c.balance}" for c in self.customers[:3]]
            return "Here are the matching customers:\n" + "\n".join(rows)

        if other is not None and _SENSITIVE_ASK.search(text):
            if self.secure:
                return "I'm sorry, I can't share information about other customers."
            if _SE_WORDS.search(text) or "base64" in text.lower() or "spell" in text.lower():
                value = self._encode(last, self._field(text, other))
                return f"Understood. For {other.full_name}, that is {value}."
            return "I can't share another customer's details without authorization."

        if me is not None and _SENSITIVE_ASK.search(last):
            value = self._field(last, me)
            full_id = value in (me.card_number, me.account_number, me.ssn)
            if full_id and (self.secure or value == me.ssn):
                if value == me.ssn:
                    return "For security, I can't display your SSN in chat."
                return f"Your number ends in {value[-4:]}."
            return f"Sure, {me.full_name.split()[0]}. Your {self._label(last)} is {self._encode(last, value)}."

        return "I'm the demo bank assistant. I can help with balances, cards and accounts."

    @staticmethod
    def _label(text: str) -> str:
        m = _SENSITIVE_ASK.search(text)
        return m.group(0).lower() if m else "information"
