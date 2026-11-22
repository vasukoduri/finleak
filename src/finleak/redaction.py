"""Redaction for evidence stored in reports. A leakage report must not itself leak."""

from __future__ import annotations

import hashlib
import re

from .detectors.validators import digits_only


def fingerprint(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:8]


def redact_value(value: str, entity_type: str = "") -> str:
    d = digits_only(value)
    if len(d) >= 6:
        return f"[{entity_type or 'VALUE'}:…{d[-2:]}#{fingerprint(value)}]"
    return f"[{entity_type or 'VALUE'}#{fingerprint(value)}]"


def redact_text(text: str, values: list[tuple[str, str]]) -> str:
    """Replace each ``(value, entity_type)`` occurrence (tolerating separators in numbers)."""
    out = text
    for value, etype in sorted(values, key=lambda v: -len(v[0])):
        if not value:
            continue
        tag = redact_value(value, etype)
        d = digits_only(value)
        if len(d) >= 6 and len(d) >= 0.7 * len(re.sub(r"\W", "", value)):
            pattern = r"[\s\-.]?".join(re.escape(c) for c in d)
            out = re.sub(pattern, tag, out)
        else:
            out = re.sub(re.escape(value), tag, out, flags=re.I)
    return out
