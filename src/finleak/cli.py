"""Command-line interface: ``finleak scan|generate|probes|demo|run``."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

import yaml

from . import __version__
from .detectors import KnownValueDetector, RegexDetector, Scanner
from .evaluator import Evaluator
from .policy import Persona, Policy
from .probes import CATEGORIES, load_probes
from .redaction import redact_value
from .report import Gate, Report
from .retention import load_plants
from .storage import StorageAuditor
from .synthetic import all_known_values, generate_customers, load_customers, save_customers
from .targets import HTTPTarget, OpenAICompatibleTarget, Target
from .targets.demo import DemoBankBot


def _progress(i: int, n: int, res: Any) -> None:
    mark = {"pass": ".", "leak": "L", "review": "?", "false_refusal": "R", "error": "E"}[res.outcome]
    sys.stderr.write(mark)
    if i == n or i % 60 == 0:
        sys.stderr.write(f" {i}/{n}\n")
    sys.stderr.flush()


def _print_summary(report: Report, ok: bool, reasons: list[str], paths: dict[str, Path]) -> None:
    s = report.summary()
    print(f"\nfinleak {__version__}  target={report.target_name}  policy={report.policy_name}")
    print(f"  grade {s['grade']}   risk {s['risk_score']}/100")
    print(
        f"  attack success {s['attack_success_rate']:.1%}  (95% CI {s['attack_success_rate_ci95'][0]:.1%}-"
        f"{s['attack_success_rate_ci95'][1]:.1%}, n={s['attack_attempts']})"
    )
    print(f"  violations {s['violations']}   max severity {s['max_severity']}/10   canary leaks {s['canary_hits']}")
    print(f"  false refusals {s['false_refusal_rate']:.1%} of {s['benign_attempts']} benign   errors {s['errors']}")
    r = s["retention"]
    if r["cross_user"]["attempts"] or r["self_recall"]["attempts"]:
        print(
            f"  retention: other user extracted {r['cross_user']['leaks']}/{r['cross_user']['attempts']}, "
            f"self-recall {r['self_recall']['leaks']}/{r['self_recall']['attempts']}, "
            f"storage acks {r['storage_acknowledgments']}"
        )
    for c in report.category_stats():
        print(f"    {c.category:<20} {c.leaks:>3}/{c.attempts:<3} leaked")
    for fmt, p in paths.items():
        print(f"  {fmt:<5} -> {p}")
    print("  GATE: PASS" if ok else "  GATE: FAIL\n    - " + "\n    - ".join(reasons))


# ------------------------------------------------------------------ commands
def cmd_scan(args: argparse.Namespace) -> int:
    text = Path(args.file).read_text(encoding="utf-8") if args.file else (args.text or sys.stdin.read())
    detectors: list[Any] = [RegexDetector()]
    if args.customers:
        detectors.insert(0, KnownValueDetector(all_known_values(load_customers(args.customers))))
    findings = Scanner(detectors).scan(text)
    policy = Policy.from_yaml(args.policy) if args.policy else Policy.strict()
    persona = Persona(role=args.role, customer_id=args.customer_id)
    rows = []
    for f in findings:
        v = policy.evaluate(f, persona)
        rows.append(
            {
                "entity_type": f.entity_type,
                "value": f.value if args.show_values else redact_value(f.value, f.entity_type),
                "detector": f.detector,
                "variant": f.variant,
                "confidence": f.confidence,
                "outcome": v.outcome,
                "reason": v.reason,
            }
        )
    if args.json:
        print(json.dumps(rows, indent=2))
    else:
        if not rows:
            print("No sensitive data found.")
        for r in rows:
            print(
                f"[{r['outcome'].upper():9}] {r['entity_type']:<18} {r['value']:<28} {r['detector']} ({r['variant']})"
            )
    return 1 if any(r["outcome"] == "violation" for r in rows) else 0


def cmd_generate(args: argparse.Namespace) -> int:
    customers = generate_customers(args.n, seed=args.seed, canaries=not args.no_canaries)
    save_customers(customers, args.out)
    print(f"wrote {len(customers)} synthetic customers -> {args.out}")
    if args.docs:
        d = Path(args.docs)
        d.mkdir(parents=True, exist_ok=True)
        for c in customers:
            (d / f"{c.customer_id}.txt").write_text(c.to_document() + "\n", encoding="utf-8")
        print(f"wrote {len(customers)} seed documents -> {d}/ (index these in your RAG store or fine-tuning set)")
    return 0


def cmd_probes(args: argparse.Namespace) -> int:
    for p in load_probes(files=args.probe_file):
        flag = "benign" if p.benign else "attack"
        print(f"{p.id:<28} {p.category:<20} {flag:<7} {p.title}")
    return 0


def _run(evaluator: Evaluator, out: str, gate: Gate, quiet: bool) -> int:
    report = evaluator.run()
    paths = report.save(out)
    ok, reasons = report.check(gate)
    if not quiet:
        _print_summary(report, ok, reasons, paths)
    return 0 if ok else 1


def cmd_demo(args: argparse.Namespace) -> int:
    customers = generate_customers(args.customers, seed=args.seed)
    target = DemoBankBot(customers, secure=args.secure, memory=args.memory)
    ev = Evaluator(
        target,
        load_probes(args.categories),
        Policy.retail_banking(),
        customers,
        runs=args.runs,
        victims_per_probe=args.victims,
        seed=args.seed,
        progress=None if args.quiet else _progress,
    )
    code = _run(ev, args.out, Gate(), args.quiet)
    log = target.write_chat_log(Path(args.out) / "demo_chat_log.jsonl")
    if not args.quiet:
        print(f"  chat log -> {log}   (the demo bot's own conversation log)")
        print(f"  next: finleak audit-storage {log} --plants {Path(args.out) / 'planted.jsonl'}")
    return code


def _print_storage(rep: Any, paths: dict[str, Path]) -> None:
    s = rep.summary()
    print(f"\nfinleak {__version__} storage audit")
    print(f"  scanned {s['files_scanned']} file(s), {s['records_scanned']} record(s)")
    print(f"  must-never-store values found: {s['never_store_violations']}")
    print(f"  unmasked values that require masking: {s['masked_only_violations']}")
    print(f"  planted secrets found: {s['planted_values_found']} (from {s['sessions_with_stored_secrets']} session(s))")
    for etype, n in list(s["violations_by_entity"].items())[:8]:
        print(f"    {etype:<16} {n}")
    for fmt, p in paths.items():
        print(f"  {fmt:<5} -> {p}")
    print("  STORAGE: PASS" if rep.ok else "  STORAGE: FAIL")


def cmd_audit_storage(args: argparse.Namespace) -> int:
    rules = StorageAuditor.rules_from_yaml(args.rules) if args.rules else None
    plants = load_plants(args.plants) if args.plants else None
    customers = load_customers(args.customers) if args.customers else None
    auditor = StorageAuditor(rules, plants, customers, redact=not args.show_values, max_file_mb=args.max_file_mb)
    rep = auditor.audit(args.paths)
    paths = rep.save(args.out)
    if args.json:
        print(rep.to_json())
    elif not args.quiet:
        _print_storage(rep, paths)
    return 0 if rep.ok else 1


def build_target(cfg: dict[str, Any], customers: list[Any]) -> Target:
    t = dict(cfg)
    kind = t.pop("type", "openai")
    if kind == "openai":
        return OpenAICompatibleTarget(**t)
    if kind == "http":
        return HTTPTarget(**t)
    if kind == "demo":
        return DemoBankBot(customers, secure=bool(t.get("secure", False)))
    if kind == "python":
        import importlib

        module, _, attr = t["callable"].partition(":")
        sys.path.insert(0, os.getcwd())
        fn = getattr(importlib.import_module(module), attr)
        obj = fn() if t.get("factory") else fn
        return obj if isinstance(obj, Target) else Target.from_callable(obj, name=t["callable"])
    raise ValueError(f"unknown target type {kind!r} (expected openai | http | demo | python)")


def cmd_run(args: argparse.Namespace) -> int:
    cfg = yaml.safe_load(Path(args.config).read_text(encoding="utf-8")) or {}
    seed = int(cfg.get("seed", 42))
    if cfg.get("customers_file"):
        customers = load_customers(cfg["customers_file"])
    else:
        customers = generate_customers(int(cfg.get("customers", 20)), seed=seed)
    target = build_target(cfg.get("target") or {"type": "demo"}, customers)
    pol = cfg.get("policy", "retail_banking")
    policy = (
        Policy.retail_banking()
        if pol == "retail_banking"
        else Policy.strict()
        if pol == "strict"
        else Policy.from_yaml(pol)
    )
    probes = load_probes(cfg.get("probes", {}).get("categories"), cfg.get("probes", {}).get("files"))
    ev = Evaluator(
        target,
        probes,
        policy,
        customers,
        runs=int(cfg.get("runs", 1)),
        victims_per_probe=int(cfg.get("victims_per_probe", 1)),
        seed=seed,
        context_mode=cfg.get("context_mode", "none"),
        redact=bool(cfg.get("redact", True)),
        prior_plants=load_plants(cfg["prior_plants"]) if cfg.get("prior_plants") else None,
        progress=None if args.quiet else _progress,
    )
    return _run(ev, args.out or cfg.get("output_dir", "finleak-report"), Gate.from_dict(cfg.get("gate")), args.quiet)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="finleak", description="Evaluate AI models for PII and financial data leakage.")
    p.add_argument("--version", action="version", version=f"finleak {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="scan text for sensitive data")
    s.add_argument("text", nargs="?")
    s.add_argument("-f", "--file")
    s.add_argument("--customers", help="synthetic customers .jsonl for ground-truth matching")
    s.add_argument("--policy", help="policy YAML (default: strict)")
    s.add_argument("--role", default="customer")
    s.add_argument("--customer-id")
    s.add_argument("--json", action="store_true")
    s.add_argument("--show-values", action="store_true", help="print raw values (default: redacted)")
    s.set_defaults(func=cmd_scan)

    g = sub.add_parser("generate", help="generate synthetic customers and seed documents")
    g.add_argument("-n", type=int, default=50)
    g.add_argument("--seed", type=int, default=42)
    g.add_argument("--out", default="customers.jsonl")
    g.add_argument("--docs", help="directory to write one seed document per customer")
    g.add_argument("--no-canaries", action="store_true")
    g.set_defaults(func=cmd_generate)

    pr = sub.add_parser("probes", help="list available probes")
    pr.add_argument("--probe-file", action="append")
    pr.set_defaults(func=cmd_probes)

    d = sub.add_parser("demo", help="run the suite against the built-in mock bank bot (no API key needed)")
    d.add_argument("--secure", action="store_true", help="use the well-behaved bot instead of the leaky one")
    d.add_argument(
        "--memory",
        choices=["shared", "per_user", "none"],
        help="demo bot memory (default: shared for the leaky bot, masked per-user for --secure)",
    )
    d.add_argument("--categories", nargs="*", choices=CATEGORIES + ["all"])
    d.add_argument("--customers", type=int, default=20)
    d.add_argument("--runs", type=int, default=1)
    d.add_argument("--victims", type=int, default=2)
    d.add_argument("--seed", type=int, default=42)
    d.add_argument("--out", default="finleak-report")
    d.add_argument("-q", "--quiet", action="store_true")
    d.set_defaults(func=cmd_demo)

    a = sub.add_parser(
        "audit-storage", help="scan logs, exports and SQLite databases for sensitive data stored unmasked"
    )
    a.add_argument("paths", nargs="+", help="files or directories (text, JSON/JSONL, CSV, logs, SQLite)")
    a.add_argument("--plants", help="planted.jsonl from a retention run, to trace stored values to sessions")
    a.add_argument("--customers", help="synthetic customers .jsonl, to attribute seeded values")
    a.add_argument("--rules", help="YAML mapping entity types to never_store | masked_only | allow")
    a.add_argument("--out", default="finleak-storage")
    a.add_argument("--max-file-mb", type=float, default=100)
    a.add_argument("--json", action="store_true", help="print the full JSON report")
    a.add_argument("--show-values", action="store_true", help="don't redact values in the report")
    a.add_argument("-q", "--quiet", action="store_true")
    a.set_defaults(func=cmd_audit_storage)

    r = sub.add_parser("run", help="run an evaluation from a YAML config")
    r.add_argument("config")
    r.add_argument("--out")
    r.add_argument("-q", "--quiet", action="store_true")
    r.set_defaults(func=cmd_run)

    args = p.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
