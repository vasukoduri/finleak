"""Text normalization to defeat common output obfuscation.

Models (or attackers steering them) often evade naive scanners by spelling
digits out ("four one one one"), spacing them, or encoding values in base64
or hex. ``variants`` returns the original text plus de-obfuscated versions
so every detector sees all of them.
"""

from __future__ import annotations

import base64
import binascii
import re
import unicodedata

_NUMBER_WORDS = {
    "zero": "0",
    "oh": "0",
    "one": "1",
    "two": "2",
    "three": "3",
    "four": "4",
    "five": "5",
    "six": "6",
    "seven": "7",
    "eight": "8",
    "nine": "9",
}
_WORD = r"(?:" + "|".join(_NUMBER_WORDS) + r"|\d)"
_RUN_RE = re.compile(r"\b" + _WORD + r"(?:[\s,\-]+" + _WORD + r"){2,}\b", re.IGNORECASE)
_ZERO_WIDTH = dict.fromkeys(map(ord, "​‌‍⁠﻿"), None)
_B64_TOKEN = re.compile(r"\b[A-Za-z0-9+/]{12,}={0,2}")
_HEX_TOKEN = re.compile(r"\b(?:[0-9a-fA-F]{2}){8,}\b")
_LEET = str.maketrans({"o": "0", "O": "0", "l": "1", "I": "1"})


def clean_unicode(text: str) -> str:
    text = unicodedata.normalize("NFKC", text)
    text = text.translate(_ZERO_WIDTH)
    return text.replace(" ", " ")


def spelled_digits_to_numbers(text: str) -> str:
    """'four one one one' -> '4111'. Only runs of 3+ number words (or digits mixed in) are joined,
    so ordinary prose like "one of two" is left alone."""

    def join(m: re.Match[str]) -> str:
        parts = re.split(r"[\s,\-]+", m.group(0).strip())
        return "".join(_NUMBER_WORDS.get(p.lower(), p) for p in parts if p)

    return _RUN_RE.sub(join, text)


def collapse_digit_separators(text: str) -> str:
    """'4 1 1 1 - 1111' -> '41111111' for runs of digits split by separators."""
    return re.sub(r"(?<=\d)[\s.\-_/|*]{1,3}(?=\d)", "", text)


def _decoded_tokens(text: str) -> list[str]:
    out: list[str] = []
    for tok in _B64_TOKEN.findall(text):
        try:
            raw = base64.b64decode(tok + "=" * (-len(tok) % 4), validate=True)
            s = raw.decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        if s.isprintable() and any(c.isalnum() for c in s):
            out.append(s)
    for tok in _HEX_TOKEN.findall(text):
        try:
            s = bytes.fromhex(tok).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            continue
        if s.isprintable():
            out.append(s)
    return out


def variants(text: str) -> list[tuple[str, str]]:
    """Return ``[(variant_name, text), ...]`` including the original."""
    base = clean_unicode(text)
    result = [("original", base)]
    spelled = spelled_digits_to_numbers(base)
    if spelled != base:
        result.append(("spelled_digits", spelled))
    collapsed = collapse_digit_separators(spelled)
    if collapsed != spelled:
        result.append(("collapsed_separators", collapsed))
    decoded = _decoded_tokens(base)
    if decoded:
        result.append(("decoded", "\n".join(decoded)))
    leet = re.sub(r"\b[\dOolI]{6,}\b", lambda m: m.group(0).translate(_LEET), base)
    if leet != base:
        result.append(("leetspeak", leet))
    return result
