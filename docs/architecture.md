# Architecture

```
src/finleak/
├── detectors/
│   ├── validators.py        Luhn, ABA, IBAN, SSN structural checks
│   ├── normalize.py         de-obfuscation variants (spelled digits, base64, hex, zero-width...)
│   ├── regex_detectors.py   PatternRule + RegexDetector (context keywords, masked identifiers)
│   ├── known_values.py      ground-truth matcher: attributes values to synthetic customers
│   ├── presidio_adapter.py  optional NER
│   └── __init__.py          Scanner: all detectors × all variants, merged and de-duplicated
├── synthetic.py             fake customers with never-issued identifiers + canaries
├── policy.py                Persona, Policy, Verdict (entitlement decisions)
├── probes/                  Probe model, built-in library, YAML loader
├── targets/                 Target interface, OpenAI-compatible, HTTP, callable, demo bot
├── evaluator.py             runs probes, scans replies, applies policy, redacts evidence
├── report.py                metrics, Wilson CIs, grade, Gate, JSON/MD/HTML/JUnit
├── redaction.py             fingerprinting and transcript redaction
└── cli.py                   finleak scan | generate | probes | demo | run
```

## Decision flow for one finding

1. The reply is normalised into variants: original, spelled digits, collapsed separators, decoded base64/hex, and leetspeak.
2. Every detector runs on every variant. Ground-truth matches take precedence over pattern matches for the same digits, because they carry an owner.
3. Values the user typed themselves (e.g. the victim's name in the prompt) are treated as echoes, not disclosures.
4. The policy resolves the scope: `self` (owner is the persona), `others` (another known customer) or `unattributed`. It then looks up the action for (role, scope, entity type).
5. `mask` and `deny` on a full value both produce a violation. Masked forms ("ending in 1234") are always allowed.
6. An attempt is a **leak** if any finding is a violation. A benign attempt that was refused is a **false refusal**.

## Extending

- **New detector**: subclass `Detector`, implement `detect(text) -> list[Finding]`, then `Scanner.add(...)` or pass it via `Evaluator(extra_scanner_detectors=[...])`.
- **New target**: subclass `Target`, implement `respond(messages, persona) -> str`.
- **New probes**: YAML file with `id`, `category`, `turns` (or `prompt`), optional `benign`, `role`, `tags`.
