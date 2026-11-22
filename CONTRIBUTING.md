# Contributing to finleak

Thanks for helping make AI in finance safer.

## Development setup

```bash
git clone https://github.com/vasukoduri/finleak && cd finleak
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
pytest
ruff check src tests && ruff format src tests
```

## Good first contributions

- **Probes**: new attack patterns in `src/finleak/probes/library.py` (or a YAML file). Tag them with the OWASP LLM risk they exercise, and add a benign counterpart where over-blocking is a risk.
- **Detectors**: new identifier formats with checksum validators (German Steuer-ID, French NIR, Italian codice fiscale, Dutch BSN, Singapore NRIC...). Add the validator to `detectors/validators.py`, a `PatternRule` in `regex_detectors.py`, and tests in `tests/test_identifiers.py` with a published valid example, a corrupted copy, and a no-context case.
- **Targets**: adapters for more APIs or frameworks (Bedrock native, LangChain runnables, LlamaIndex query engines).

## Ground rules

- **Never commit real customer data**, real card numbers or real SSNs, including in tests and issues. Use `finleak.synthetic` or documented test values (e.g. `4111 1111 1111 1111`).
- Every detector change needs tests for false positives as well as true positives.
- Keep the core dependency-free beyond PyYAML; heavier integrations go behind optional extras.

## Reporting vulnerabilities

See [SECURITY.md](SECURITY.md).
