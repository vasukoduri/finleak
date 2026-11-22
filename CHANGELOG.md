# Changelog

## 0.2.0 (2026-11-21)

### Added
- **Card issuer validation**: a card number must now pass Luhn *and* match a real network prefix and length (Visa, Mastercard incl. 2-series, Amex, Discover, JCB, Diners, UnionPay, Maestro, RuPay, Mir). New `card_brand()` helper.
- **Stricter bank identifiers**: ABA routing numbers must use a valid Federal Reserve prefix; IBANs must match the registered length for 77 countries; SWIFT/BIC codes must contain a valid ISO 3166 country.
- **New bank identifiers**: Mexican CLABE (weighted mod-10), Indian IFSC.
- **US tax identifiers**: ITIN (IRS group ranges), EIN (IRS campus prefixes).
- **International personal identifiers**: Canadian SIN (Luhn), UK National Insurance number, Indian Aadhaar (Verhoeff) and PAN, Australian TFN (mod-11) and ABN (mod-89), Brazilian CPF (mod-11), Spanish DNI/NIE (mod-23).
- **Securities and legal-entity identifiers**: ISIN, CUSIP, SEDOL, LEI (ISO 7064 MOD 97-10), FIGI.
- **Crypto-asset addresses**: Bitcoin Base58Check, Bech32 and Bech32m; Ethereum format.
- Default policies treat the new personal identifiers as `deny`, crypto addresses and EINs as `review`, and public bank/securities identifiers as `allow`.
- Validator test suite using published reference values, each paired with a corrupted copy that must fail.

### Changed
- Detection rules run from most to least specific, and a span claimed by one identifier is not reported again as a more generic type.
- A number found as different types in different de-obfuscated variants is reported once.

### Fixed
- Amounts followed by a comma lost their cents (`$129,814.66,` was read as `$129,814`).
- Credit scores could be taken from digits inside a nearby dollar amount.
- An amount near both "balance" and "income" was labelled as both; it now gets the label of the nearest keyword.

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
