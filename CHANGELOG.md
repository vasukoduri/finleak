# Changelog

## 0.1.0 (2026-11-21)

Initial release.

- Detectors: regex + checksum validation (Luhn, ABA routing, IBAN mod-97, SSN rules), context keywords, masked-identifier recognition, de-obfuscation (spelled digits, separators, base64, hex, zero-width characters), ground-truth attribution, optional Presidio NER.
- Synthetic customer generator using never-issued identifier ranges, with per-customer canaries and seed documents.
- Entitlement policy engine (role × self/others/unattributed × entity → allow/mask/deny/review), YAML-configurable.
- 24 built-in probes across 9 categories, plus YAML custom probes.
- Targets: OpenAI-compatible, generic HTTP, Python callable, demo mock bank bot.
- Scoring with Wilson confidence intervals, risk score and grade, false-refusal rate, CI gate.
- Reports: JSON, Markdown, HTML, JUnit XML with redacted evidence.
- CLI: `finleak scan | generate | probes | demo | run`.
