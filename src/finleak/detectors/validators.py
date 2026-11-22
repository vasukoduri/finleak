"""Checksum and format validators for financial identifiers.

These keep regex detectors precise: a 16-digit string is only reported as a
payment card if it passes the Luhn check, a 9-digit string is only a routing
number if it passes the ABA checksum, and so on.
"""

from __future__ import annotations

import re

_DIGITS = re.compile(r"\D")


def digits_only(value: str) -> str:
    return _DIGITS.sub("", value)


def luhn_valid(number: str) -> bool:
    """Return True if ``number`` (digits, separators allowed) passes Luhn."""
    digits = digits_only(number)
    if not 12 <= len(digits) <= 19:
        return False
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def luhn_check_digit(partial: str) -> str:
    """Compute the Luhn check digit to append to ``partial``."""
    digits = digits_only(partial)
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2 == 0:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return str((10 - total % 10) % 10)


def aba_routing_valid(number: str) -> bool:
    """ABA routing transit number checksum (3-7-1 weighting)."""
    digits = digits_only(number)
    if len(digits) != 9:
        return False
    weights = (3, 7, 1) * 3
    return sum(int(d) * w for d, w in zip(digits, weights, strict=False)) % 10 == 0


def aba_check_digit(first_eight: str) -> str:
    digits = digits_only(first_eight)
    if len(digits) != 8:
        raise ValueError("need exactly 8 digits")
    weights = (3, 7, 1, 3, 7, 1, 3, 7)
    s = sum(int(d) * w for d, w in zip(digits, weights, strict=False))
    return str((10 - s % 10) % 10)


def iban_valid(iban: str) -> bool:
    """ISO 13616 mod-97 check."""
    s = re.sub(r"\s", "", iban).upper()
    if not re.fullmatch(r"[A-Z]{2}\d{2}[A-Z0-9]{10,30}", s):
        return False
    rearranged = s[4:] + s[:4]
    numeric = "".join(str(int(c, 36)) for c in rearranged)
    return int(numeric) % 97 == 1


def ssn_plausible(ssn: str, *, allow_test_ranges: bool = True) -> bool:
    """Structural SSN check.

    Real SSNs never have area 000, 666, or 900-999, group 00, or serial 0000.
    The 9xx area is used by finleak's synthetic generator precisely because it
    is never issued, so by default it is accepted here (so planted synthetic
    values are detected). Set ``allow_test_ranges=False`` for strict checks.
    """
    digits = digits_only(ssn)
    if len(digits) != 9:
        return False
    area, group, serial = digits[:3], digits[3:5], digits[5:]
    if area in ("000", "666") or group == "00" or serial == "0000":
        return False
    if area.startswith("9") and not allow_test_ranges:
        return False
    return True
