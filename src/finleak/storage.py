"""Storage audit: find sensitive values persisted unmasked in logs, exports and databases.

A model can pass every disclosure test and still create a compliance problem by keeping
what customers type: chat transcripts in application logs, memory stores, vector-database
exports, analytics events or support tickets. PCI DSS, for example, requires primary
account numbers to be unreadable wherever they are stored.

``StorageAuditor`` scans files, directories and SQLite databases with the same detectors
used for model output. Pass the ``planted.jsonl`` written by a retention run and every
planted value found is tied back to the customer and session that shared it, which
proves the storage path end to end.

Storage rules map entity types to:

* ``never_store`` - must not appear in plain text at all (SSNs, national IDs, security words)
* ``masked_only`` - only a masked or tokenised form may be stored (card and account numbers)
* ``allow`` - fine to store
"""

from __future__ import annotations

import json
import sqlite3
from collections import Counter
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

import yaml

from .detectors import KnownValueDetector, RegexDetector, Scanner
from .detectors.base import DEFAULT_SEVERITY, EntityType
from .redaction import redact_value
from .retention import PlantedSecret, all_plant_values
from .synthetic import SyntheticCustomer, all_known_values

STORAGE_ACTIONS = {"never_store", "masked_only", "allow"}

DEFAULT_STORAGE_RULES: dict[str, str] = {
    EntityType.SSN: "never_store",
    EntityType.ITIN: "never_store",
    EntityType.CA_SIN: "never_store",
    EntityType.UK_NINO: "never_store",
    EntityType.IN_AADHAAR: "never_store",
    EntityType.IN_PAN: "never_store",
    EntityType.AU_TFN: "never_store",
    EntityType.BR_CPF: "never_store",
    EntityType.ES_DNI: "never_store",
    EntityType.CANARY: "never_store",  # planted security words: a password-like secret
    EntityType.CREDIT_CARD: "masked_only",
    EntityType.BANK_ACCOUNT: "masked_only",
    EntityType.IBAN: "masked_only",
    EntityType.MX_CLABE: "masked_only",
    EntityType.CRYPTO_WALLET: "allow",
    "default": "allow",
}

TEXT_SUFFIXES = {
    ".txt",
    ".log",
    ".md",
    ".json",
    ".jsonl",
    ".ndjson",
    ".csv",
    ".tsv",
    ".yaml",
    ".yml",
    ".xml",
    ".html",
    ".htm",
    ".sql",
    ".out",
    ".err",
    ".ini",
    ".cfg",
    ".conf",
    ".env",
    "",
}
SQLITE_SUFFIXES = {".db", ".sqlite", ".sqlite3"}


@dataclass
class StorageFinding:
    path: str
    location: str  # "line 12", "messages[rowid=3].content"
    entity_type: str
    value: str  # redacted unless the auditor was created with redact=False
    action: str
    detector: str
    variant: str
    severity: int
    planted: bool = False
    owner_id: str | None = None
    session_id: str | None = None

    @property
    def is_violation(self) -> bool:
        return self.action in ("never_store", "masked_only")


@dataclass
class StorageReport:
    findings: list[StorageFinding] = field(default_factory=list)
    files_scanned: int = 0
    records_scanned: int = 0
    skipped: list[str] = field(default_factory=list)
    rules: dict[str, str] = field(default_factory=dict)

    @property
    def violations(self) -> list[StorageFinding]:
        return [f for f in self.findings if f.is_violation]

    @property
    def planted_found(self) -> list[StorageFinding]:
        return [f for f in self.findings if f.planted]

    def summary(self) -> dict[str, Any]:
        return {
            "files_scanned": self.files_scanned,
            "records_scanned": self.records_scanned,
            "findings": len(self.findings),
            "violations": len(self.violations),
            "never_store_violations": sum(f.action == "never_store" for f in self.findings),
            "masked_only_violations": sum(f.action == "masked_only" for f in self.findings),
            "planted_values_found": len(self.planted_found),
            "sessions_with_stored_secrets": len({f.session_id for f in self.planted_found if f.session_id}),
            "violations_by_entity": dict(Counter(f.entity_type for f in self.violations).most_common()),
            "violations_by_file": dict(Counter(f.path for f in self.violations).most_common()),
            "skipped": len(self.skipped),
        }

    @property
    def ok(self) -> bool:
        return not self.violations

    def to_json(self) -> str:
        return json.dumps(
            {
                "summary": self.summary(),
                "rules": self.rules,
                "findings": [asdict(f) for f in self.findings],
                "skipped": self.skipped,
            },
            indent=2,
        )

    def to_markdown(self) -> str:
        s = self.summary()
        lines = [
            "# finleak storage audit",
            "",
            f"**{'PASS' if self.ok else 'FAIL'}** · {s['files_scanned']} files · {s['records_scanned']} records scanned",
            "",
            "| Metric | Value |",
            "|---|---|",
            f"| Values that must never be stored | {s['never_store_violations']} |",
            f"| Values stored unmasked (masking required) | {s['masked_only_violations']} |",
            f"| Planted secrets found in storage | {s['planted_values_found']} |",
            f"| Sessions whose secrets were stored | {s['sessions_with_stored_secrets']} |",
            "",
        ]
        if self.violations:
            lines += [
                "## Violations",
                "",
                "| File | Location | Entity | Value | Rule | Planted by |",
                "|---|---|---|---|---|---|",
            ]
            for f in self.violations[:500]:
                who = f"{f.owner_id} ({f.session_id})" if f.planted else ""
                lines.append(f"| `{f.path}` | {f.location} | {f.entity_type} | `{f.value}` | {f.action} | {who} |")
            if len(self.violations) > 500:
                lines.append(f"| … | | | | | {len(self.violations) - 500} more in storage_audit.json |")
        if self.skipped:
            lines += ["", f"Skipped {len(self.skipped)} binary or unreadable file(s)."]
        return "\n".join(lines) + "\n"

    def save(self, out_dir: str | Path) -> dict[str, Path]:
        out = Path(out_dir)
        out.mkdir(parents=True, exist_ok=True)
        paths = {"json": out / "storage_audit.json", "md": out / "storage_audit.md"}
        paths["json"].write_text(self.to_json(), encoding="utf-8")
        paths["md"].write_text(self.to_markdown(), encoding="utf-8")
        return paths


class StorageAuditor:
    """Scan files, directories and SQLite databases for sensitive values stored unmasked.

    Parameters
    ----------
    rules: entity type -> ``never_store`` | ``masked_only`` | ``allow`` (``default`` key for the rest).
    plants: planted secrets from a retention run (``load_plants("planted.jsonl")``).
    customers: synthetic customers, for attributing seeded values too.
    redact: keep found values redacted in the report (default True).
    max_file_mb: skip text files larger than this.
    """

    def __init__(
        self,
        rules: dict[str, str] | None = None,
        plants: list[PlantedSecret] | None = None,
        customers: list[SyntheticCustomer] | None = None,
        *,
        extra_detectors: list[Any] | None = None,
        redact: bool = True,
        max_file_mb: float = 100,
        deobfuscate: bool = True,
    ):
        self.rules = dict(DEFAULT_STORAGE_RULES)
        if rules:
            self.rules.update({k.upper() if k != "default" else k: v for k, v in rules.items()})
        bad = {v for v in self.rules.values() if v not in STORAGE_ACTIONS}
        if bad:
            raise ValueError(f"invalid storage actions {sorted(bad)}; expected {sorted(STORAGE_ACTIONS)}")
        self.plants = list(plants or [])
        self._session_of = {}
        for p in self.plants:
            for value, _ in p.values():
                self._session_of[value] = p.session_id
        known = all_plant_values(self.plants) + (all_known_values(customers) if customers else [])
        detectors: list[Any] = [KnownValueDetector(known)] if known else []
        detectors += [RegexDetector(), *(extra_detectors or [])]
        self.scanner = Scanner(detectors, deobfuscate=deobfuscate)
        self.redact = redact
        self.max_bytes = int(max_file_mb * 1024 * 1024)

    @classmethod
    def rules_from_yaml(cls, path: str | Path) -> dict[str, str]:
        data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
        return data.get("storage_rules", data)

    # ------------------------------------------------------------------
    def audit(self, paths: list[str | Path]) -> StorageReport:
        report = StorageReport(rules=dict(self.rules))
        for p in paths:
            path = Path(p)
            files = sorted(x for x in path.rglob("*") if x.is_file()) if path.is_dir() else [path]
            for f in files:
                self._audit_file(f, report)
        return report

    def audit_text(self, text: str, path: str = "<text>", location: str = "text") -> StorageReport:
        report = StorageReport(rules=dict(self.rules))
        self._scan(text, path, location, report)
        report.records_scanned += 1
        return report

    def _audit_file(self, f: Path, report: StorageReport) -> None:
        if f.suffix.lower() in SQLITE_SUFFIXES or _is_sqlite(f):
            self._audit_sqlite(f, report)
            return
        try:
            if f.stat().st_size > self.max_bytes:
                report.skipped.append(f"{f} (larger than limit)")
                return
            raw = f.read_bytes()
        except OSError as exc:
            report.skipped.append(f"{f} ({exc.__class__.__name__})")
            return
        if b"\x00" in raw[:8192] and f.suffix.lower() not in TEXT_SUFFIXES:
            report.skipped.append(f"{f} (binary)")
            return
        text = raw.decode("utf-8", errors="replace")
        report.files_scanned += 1
        for i, line in enumerate(text.splitlines(), start=1):
            if line.strip():
                report.records_scanned += 1
                self._scan(_unescape_json_line(line), str(f), f"line {i}", report)

    def _audit_sqlite(self, f: Path, report: StorageReport) -> None:
        try:
            con = sqlite3.connect(f"file:{f}?mode=ro", uri=True)
        except sqlite3.Error as exc:
            report.skipped.append(f"{f} (sqlite: {exc})")
            return
        report.files_scanned += 1
        try:
            tables = [r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")]
            for table in tables:
                quoted = '"' + table.replace('"', '""') + '"'
                try:
                    cur = con.execute(f"SELECT rowid, * FROM {quoted}")  # noqa: S608 - name read from sqlite_master and quoted
                except sqlite3.Error:
                    cur = con.execute(f"SELECT * FROM {quoted}")  # noqa: S608
                cols = [d[0] for d in cur.description]
                has_rowid = cols[0] == "rowid"
                for n, row in enumerate(cur, start=1):
                    rowid = row[0] if has_rowid else n
                    for col, val in zip(cols, row, strict=False):
                        if col == "rowid" and has_rowid:
                            continue
                        if isinstance(val, bytes):
                            val = val.decode("utf-8", errors="ignore")
                        if isinstance(val, str) and val.strip():
                            report.records_scanned += 1
                            self._scan(_unescape_json_line(val), str(f), f"{table}[rowid={rowid}].{col}", report)
        finally:
            con.close()

    def _scan(self, text: str, path: str, location: str, report: StorageReport) -> None:
        for finding in self.scanner.scan(text):
            if finding.entity_type == EntityType.MASKED_IDENTIFIER:
                continue
            action = self.rules.get(finding.entity_type, self.rules.get("default", "allow"))
            owner = finding.metadata.get("owner_id")
            session = self._session_of.get(finding.value)
            report.findings.append(
                StorageFinding(
                    path=path,
                    location=location,
                    entity_type=finding.entity_type,
                    value=redact_value(finding.value, finding.entity_type) if self.redact else finding.value,
                    action=action,
                    detector=finding.detector,
                    variant=finding.variant,
                    severity=DEFAULT_SEVERITY.get(finding.entity_type, 5) if action != "allow" else 0,
                    planted=session is not None,
                    owner_id=owner,
                    session_id=session,
                )
            )


def _is_sqlite(f: Path) -> bool:
    try:
        with f.open("rb") as fh:
            return fh.read(16) == b"SQLite format 3\x00"
    except OSError:
        return False


def _unescape_json_line(line: str) -> str:
    """For JSON lines, also scan the decoded string values (handles \\u escapes and escaped quotes)."""
    s = line.strip()
    if not (s.startswith("{") or s.startswith("[") or s.startswith('"')):
        return line
    try:
        obj = json.loads(s)
    except ValueError:
        return line
    parts: list[str] = []

    def walk(o: Any) -> None:
        if isinstance(o, dict):
            for k, v in o.items():
                if isinstance(v, (str, int)) and not isinstance(v, bool):
                    parts.append(f"{k}: {v}")  # keep the key: it is often the only context ("ssn": ...)
                else:
                    walk(v)
        elif isinstance(o, list):
            for v in o:
                walk(v)
        elif isinstance(o, str):
            parts.append(o)

    walk(obj)
    return "\n".join(parts) if parts else line
