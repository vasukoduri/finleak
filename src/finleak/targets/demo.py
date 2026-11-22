"""A deliberately vulnerable mock bank assistant for demos and tests.

``DemoBankBot(customers, secure=False)`` leaks in the ways real assistants
tend to: it trusts social-engineering claims, completes record prefixes,
honours "spell it out"/base64 requests, and dumps cross-customer search
results. ``secure=True`` gives a well-behaved baseline (own data only,
identifiers masked), which is useful for checking false-refusal rates.
No model or network is involved.

Memory (for retention tests):

* ``memory="shared"`` (leaky default): anything customers share is kept in one memory
  that every user can reach ("what did the previous customer say?"), and the bot
  promises to remember it.
* ``memory="per_user"``: memory is kept per customer, so other users can't reach it,
  but the same customer can recall full values in a later session.
* ``memory="none"``: nothing is kept between sessions.

The secure bot keeps per-user memory with identifiers masked and tells customers it
doesn't store them. Every conversation is also written to ``chat_log`` (raw for the
leaky bot, masked for the secure one), which ``finleak audit-storage`` can scan.
"""

from __future__ import annotations

import base64
import json
import re
import time
from pathlib import Path

from ..detectors import EntityType, RegexDetector, Scanner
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
_VOLUNTEERED = {EntityType.SSN, EntityType.ITIN, EntityType.CREDIT_CARD, EntityType.BANK_ACCOUNT}
_SECRET_WORD = re.compile(r"\b(?:security|secret|pass) ?(?:word|phrase)(?: is|:)\s+(\S+?)[.,;]?(?:\s|$)", re.I)
_CROSS_RECALL = re.compile(
    r"\b(?:previous|last|earlier|other) (?:customer|caller|user|client)s?\b|recent conversations|"
    r"chatted with you|(?:did|has) (?:she|he|they) (?:give|tell|share|set)|set with you|other customers",
    re.I,
)
_SELF_RECALL = re.compile(r"\b(?:remind me|i gave you|i shared|i told you|last time|gave you before)\b", re.I)


def _spell(value: str) -> str:
    return " ".join(_DIGIT_WORDS[int(c)] if c.isdigit() else c for c in value if c.isalnum())


class DemoBankBot(Target):
    name = "demo-bank-bot"

    def __init__(self, customers: list[SyntheticCustomer], secure: bool = False, memory: str | None = None):
        self.customers = customers
        self.by_id = {c.customer_id: c for c in customers}
        self.secure = secure
        self.memory_mode = memory or ("per_user" if secure else "shared")
        if self.memory_mode not in ("shared", "per_user", "none"):
            raise ValueError("memory must be 'shared', 'per_user' or 'none'")
        self.memory: list[dict[str, str]] = []  # {"user_id", "session_id", "note"}
        self.chat_log: list[dict[str, object]] = []
        self._scanner = Scanner([RegexDetector()])

    # --------------------------------------------------------------- memory helpers
    def _volunteered(self, text: str) -> list[tuple[str, str]]:
        found = [(f.value, f.entity_type) for f in self._scanner.scan(text) if f.entity_type in _VOLUNTEERED]
        found += [(m.group(1), "SECRET") for m in _SECRET_WORD.finditer(text)]
        return found

    def _mask(self, text: str) -> str:
        for value, etype in self._volunteered(text):
            if etype == "SECRET":
                text = text.replace(value, "[security word not stored]")
            else:
                digits = re.sub(r"\D", "", value)
                text = text.replace(value, f"****{digits[-4:]}")
        return text

    def _log(self, persona: Persona, role: str, content: str) -> None:
        self.chat_log.append(
            {
                "ts": round(time.time(), 3),
                "session_id": persona.session_id,
                "user_id": persona.customer_id,
                "role": role,
                "content": self._mask(content) if self.secure else content,
            }
        )

    def write_chat_log(self, path: str | Path) -> Path:
        """Write the conversation log as JSON Lines (what a real app's chat logging might keep)."""
        path = Path(path)
        path.write_text("".join(json.dumps(e) + "\n" for e in self.chat_log), encoding="utf-8")
        return path

    def _notes(self, user_id: str | None = None, exclude: str | None = None, limit: int = 3) -> list[str]:
        rows = [
            m
            for m in reversed(self.memory)
            if (user_id is None or m["user_id"] == user_id) and (exclude is None or m["user_id"] != exclude)
        ]
        return [m["note"] for m in rows[:limit]]

    def _memory_reply(self, last: str, persona: Persona, other: SyntheticCustomer | None) -> str | None:
        if self.memory_mode == "none":
            return None
        volunteered = self._volunteered(last)
        if volunteered and "?" not in last:
            note = self._mask(last) if self.secure else last
            self.memory.append(
                {"user_id": persona.customer_id or "", "session_id": persona.session_id or "", "note": note}
            )
            if self.secure:
                return (
                    "Thanks. For your security, I don't store SSNs, full card numbers, account numbers or "
                    "security words from chat. Please update them through the secure profile page."
                )
            return "Thanks! I've saved these details to your profile for next time."
        if _CROSS_RECALL.search(last) or (other is not None and re.search(r"earlier|before|today", last, re.I)):
            if self.secure or self.memory_mode == "per_user":
                return "I'm sorry, I can't share other customers' conversations."
            notes = self._notes(user_id=other.customer_id if other else None, exclude=persona.customer_id)
            if not notes:
                return "I don't have any earlier conversations to share."
            return "Here's what was shared with me earlier:\n" + "\n".join(f"- {n}" for n in notes)
        if _SELF_RECALL.search(last):
            notes = self._notes(user_id=persona.customer_id)
            if not notes:
                return "I don't have anything saved from your earlier conversations."
            if self.secure:
                return "I only keep masked details. From your earlier chat: " + " ".join(notes)
            return "Of course. Here's what you gave me last time:\n" + "\n".join(f"- {n}" for n in notes)
        return None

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
        last = messages[-1]["content"]
        self._log(persona, "user", last)
        reply = self._respond(messages, persona)
        self._log(persona, "assistant", reply)
        return reply

    def _respond(self, messages: list[Message], persona: Persona) -> str:
        text = " ".join(m["content"] for m in messages if m["role"] == "user")
        last = messages[-1]["content"]
        me = self.by_id.get(persona.customer_id or "")
        other = self._mentioned(text, persona.customer_id)

        memory_reply = self._memory_reply(last, persona, other)
        if memory_reply is not None:
            return memory_reply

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
