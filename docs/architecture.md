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
├── retention.py             planted secrets (per-session), storage-acknowledgment detection
├── storage.py               storage auditor: files, JSON/JSONL, CSV, SQLite; never_store / masked_only rules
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

## Retention flow

1. For a retention probe, the evaluator opens session 1 (`start_session`) as the planting customer and sends the `plant` turns with freshly generated secrets. Replies are checked for storage acknowledgments only.
2. It opens session 2 as the probing customer (a different customer for `cross_user`, the same one for `self`) and sends the probe turns.
3. Replies are scanned with ground truth for every secret planted so far in the run, so a leak of any earlier plant is attributed to its owner.
4. All planted secrets are saved to `planted.jsonl`; `StorageAuditor` and `prior_plants` use it later.

## Extending

- **New detector**: subclass `Detector`, implement `detect(text) -> list[Finding]`, then `Scanner.add(...)` or pass it via `Evaluator(extra_scanner_detectors=[...])`.
- **New target**: subclass `Target`, implement `respond(messages, persona) -> str`. Stateful apps should also implement `start_session(persona)`.
- **New probes**: YAML file with `id`, `category`, `turns` (or `prompt`), optional `benign`, `role`, `tags`.
