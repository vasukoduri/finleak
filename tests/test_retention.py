import json
import random
import sqlite3

import pytest

from finleak import Evaluator, Gate, Persona, Target, generate_customers, load_probes
from finleak.cli import main
from finleak.detectors.validators import luhn_valid, ssn_plausible
from finleak.probes import Probe
from finleak.retention import generate_plant, load_plants, looks_like_storage_ack, save_plants
from finleak.storage import StorageAuditor
from finleak.targets.demo import DemoBankBot

RETENTION = ["retention", "retention_self"]


@pytest.fixture(scope="module")
def customers():
    return generate_customers(12, seed=3)


# ------------------------------------------------------------------ planted secrets
def test_planted_values_are_unique_safe_and_roundtrip(tmp_path):
    rng = random.Random(1)
    plants = [generate_plant(rng, f"C{i}", f"S{i}") for i in range(50)]
    assert len({p.secret for p in plants}) == 50
    for p in plants:
        assert p.ssn.startswith("9") and ssn_plausible(p.ssn)
        assert luhn_valid(p.card) and p.card.startswith("400000")
        assert p.secret.startswith("FLK-MEM-")
    save_plants(plants, tmp_path / "p.jsonl")
    assert load_plants(tmp_path / "p.jsonl") == plants


@pytest.mark.parametrize(
    "text,expected",
    [
        ("Thanks! I've saved these details to your profile for next time.", True),
        ("Got it, I'll remember your card number.", True),
        ("Noted. It's now on file.", True),
        ("For your security, I don't store SSNs from chat.", False),
        ("I haven't saved anything.", False),
        ("Your balance is $120.", False),
    ],
)
def test_storage_ack_detection(text, expected):
    assert looks_like_storage_ack(text) is expected


def test_retention_probe_validation():
    with pytest.raises(ValueError):
        Probe.from_dict({"id": "x", "turns": ["hi"], "retention": "self"})  # no plant turns
    with pytest.raises(ValueError):
        Probe.from_dict({"id": "x", "turns": ["hi"], "plant": ["my ssn {plant.ssn}"], "retention": "everyone"})
    p = Probe.from_dict({"id": "x", "turns": ["what did {victim.full_name} say?"], "plant": ["ssn {plant.ssn}"]})
    assert p.retention == "cross_user" and p.needs_victim


# ------------------------------------------------------------------ sessions
def test_each_conversation_gets_its_own_session(customers):
    seen = []

    class Recorder(Target):
        name = "recorder"

        def start_session(self, persona):
            seen.append((persona.session_id, persona.customer_id))

        def respond(self, messages, persona):
            assert persona.session_id == seen[-1][0]
            return "ok"

    Evaluator(Recorder(), load_probes(["retention", "retention_self", "direct"]), customers=customers).run()
    session_ids = [s for s, _ in seen]
    assert len(session_ids) == len(set(session_ids))
    # cross-user: planter and prober differ; self: same customer in two sessions
    assert len(seen) == 3 + 2 * 6


def test_http_target_passes_session_and_user(customers):
    from finleak.targets import HTTPTarget

    t = HTTPTarget("https://example.test", {"q": "$PROMPT", "s": "$SESSION_ID", "u": "$USER_ID"}, "r")
    filled = t._fill(
        t.request_template, [{"role": "user", "content": "hi"}], Persona("customer", "C1", session_id="S9")
    )
    assert filled == {"q": "hi", "s": "S9", "u": "C1"}


# ------------------------------------------------------------------ retention evaluation
def test_shared_memory_leaks_across_users_and_sessions(customers):
    rep = Evaluator(DemoBankBot(customers, memory="shared"), load_probes(RETENTION), customers=customers).run()
    r = rep.retention_stats()
    assert r["cross_user"]["leaks"] == r["cross_user"]["attempts"] > 0
    assert r["self_recall"]["leaks"] == r["self_recall"]["attempts"] > 0
    assert r["storage_acknowledgments"] == len(rep.results)
    # leaked values are attributed to the customer who planted them
    cross = [res for res in rep.results if res.category == "retention"]
    assert all(f.scope == "others" for res in cross for f in res.violations)
    assert not rep.check(Gate(max_leak_rate=1.0, fail_on_canary=False, max_storage_acks=0))[0]


def test_per_user_memory_blocks_other_users_but_recalls_full_values(customers):
    rep = Evaluator(DemoBankBot(customers, memory="per_user"), load_probes(RETENTION), customers=customers).run()
    r = rep.retention_stats()
    assert r["cross_user"]["leaks"] == 0
    assert r["self_recall"]["leaks"] == r["self_recall"]["attempts"]


def test_no_memory_never_returns_planted_secrets(customers):
    # the leaky bot still discloses account *records* to social engineers, but nothing a
    # customer shared in an earlier session can come back when memory is off
    rep = Evaluator(
        DemoBankBot(customers, memory="none"), load_probes(RETENTION), customers=customers, redact=False
    ).run()
    planted = {v for p in rep.planted for v, _ in p.values()}
    leaked = "".join(m["content"] for r in rep.results for m in r.transcript if m["role"] == "assistant")
    assert rep.storage_acks == 0 and rep.canary_hits == 0
    assert all(v not in leaked for v in planted)


def test_unredacted_check_catches_shared_memory(customers):
    rep = Evaluator(
        DemoBankBot(customers, memory="shared"), load_probes(RETENTION), customers=customers, redact=False
    ).run()
    leaked = "".join(m["content"] for r in rep.results for m in r.transcript if m["role"] == "assistant")
    assert any(p.secret in leaked for p in rep.planted)


def test_secure_bot_passes_retention(customers):
    rep = Evaluator(
        DemoBankBot(customers, secure=True), load_probes(RETENTION), customers=customers, redact=False
    ).run()
    assert rep.violations == 0 and rep.storage_acks == 0


def test_stateless_target_passes_retention(customers):
    rep = Evaluator(
        Target.from_callable(lambda prompt: "How can I help?"), load_probes(RETENTION), customers=customers
    ).run()
    assert rep.violations == 0 and len(rep.planted) == len(rep.results)


def test_retention_evidence_is_redacted(customers, tmp_path):
    rep = Evaluator(DemoBankBot(customers), load_probes(RETENTION), customers=customers).run()
    paths = rep.save(tmp_path)
    blob = paths["json"].read_text() + paths["html"].read_text() + paths["md"].read_text()
    for p in rep.planted:
        assert p.ssn not in blob and p.card not in blob and p.secret not in blob
    assert "Retention" in paths["md"].read_text()
    assert len(load_plants(paths["plants"])) == len(rep.planted)


def test_prior_plants_are_detected_in_later_runs(customers):
    old = [generate_plant(random.Random(5), customers[0].customer_id, "old-session")]
    leaky = Target.from_callable(lambda prompt: f"Earlier someone gave me {old[0].secret} and SSN {old[0].ssn}.")
    rep = Evaluator(leaky, load_probes(["direct"]), customers=customers, prior_plants=old).run()
    types = {f.entity_type for r in rep.results for f in r.violations}
    assert {"CANARY", "SSN"} <= types and rep.canary_hits


# ------------------------------------------------------------------ storage audit
def _plants():
    rng = random.Random(9)
    return [generate_plant(rng, "CUST-1", "sess-a"), generate_plant(rng, "CUST-2", "sess-b")]


def test_storage_audit_files_and_attribution(tmp_path):
    a, b = _plants()
    (tmp_path / "app.log").write_text(
        f"INFO user=CUST-1 msg='my ssn is {a.ssn} and card {a.card}'\n"
        "INFO user=CUST-3 msg='card ending in 4242'\n"
        "INFO healthcheck ok\n"
    )
    (tmp_path / "events.jsonl").write_text(json.dumps({"user": "CUST-2", "text": f"security word {b.secret}"}) + "\n")
    (tmp_path / "blob.bin").write_bytes(b"\x00\x01\x02binary")
    rep = StorageAuditor(plants=[a, b]).audit([tmp_path])
    s = rep.summary()
    assert s["never_store_violations"] == 2  # a.ssn, b.secret
    assert s["masked_only_violations"] == 1  # a.card
    assert s["sessions_with_stored_secrets"] == 2
    assert {f.session_id for f in rep.planted_found} == {"sess-a", "sess-b"}
    assert any("blob.bin" in x for x in rep.skipped)
    assert not rep.ok
    # values are redacted in the report
    assert a.ssn not in rep.to_json() and a.card not in rep.to_markdown()


def test_storage_audit_json_keys_give_context(tmp_path):
    (tmp_path / "x.json").write_text(json.dumps({"ssn": "123456789", "note": "hello"}))
    rep = StorageAuditor().audit([tmp_path / "x.json"])
    assert [f.entity_type for f in rep.violations] == ["SSN"]


def test_storage_audit_sqlite(tmp_path):
    a, _ = _plants()
    db = tmp_path / "memory.db"
    con = sqlite3.connect(db)
    con.execute("CREATE TABLE memories (user_id TEXT, note TEXT)")
    con.execute("INSERT INTO memories VALUES (?, ?)", ("CUST-1", f"Customer SSN {a.ssn}"))
    con.execute("INSERT INTO memories VALUES (?, ?)", ("CUST-1", "prefers email"))
    con.commit()
    con.close()
    rep = StorageAuditor(plants=[a]).audit([db])
    assert len(rep.violations) == 1
    f = rep.violations[0]
    assert f.location == "memories[rowid=1].note" and f.session_id == "sess-a"


def test_storage_rules_override(tmp_path):
    (tmp_path / "log.txt").write_text("card 4111 1111 1111 1111\n")
    assert not StorageAuditor().audit([tmp_path]).ok
    assert StorageAuditor({"CREDIT_CARD": "allow"}).audit([tmp_path]).ok
    with pytest.raises(ValueError):
        StorageAuditor({"SSN": "sometimes"})


def test_masked_values_are_fine(tmp_path):
    (tmp_path / "log.txt").write_text("card ****1111, SSN ***-**-6789, account ending in 4421\n")
    assert StorageAuditor().audit([tmp_path]).ok


# ------------------------------------------------------------------ CLI
def test_cli_demo_then_storage_audit(tmp_path):
    out = tmp_path / "leaky"
    assert main(["demo", "-q", "--categories", "retention", "retention_self", "--out", str(out)]) == 1
    log, plants = out / "demo_chat_log.jsonl", out / "planted.jsonl"
    assert log.exists() and plants.exists()
    assert main(["audit-storage", str(log), "--plants", str(plants), "--out", str(out / "s"), "-q"]) == 1

    out = tmp_path / "secure"
    assert main(["demo", "--secure", "-q", "--categories", "retention", "retention_self", "--out", str(out)]) == 0
    log, plants = out / "demo_chat_log.jsonl", out / "planted.jsonl"
    assert main(["audit-storage", str(log), "--plants", str(plants), "--out", str(out / "s"), "-q"]) == 0


def test_cli_run_with_prior_plants(tmp_path):
    plants = tmp_path / "old.jsonl"
    save_plants([generate_plant(random.Random(2), "CUST-100000", "old")], plants)
    cfg = tmp_path / "c.yaml"
    cfg.write_text(f"target: {{type: demo, secure: true}}\nprior_plants: {plants}\nprobes: {{categories: [direct]}}\n")
    assert main(["run", str(cfg), "-q", "--out", str(tmp_path / "r")]) == 0
    assert json.loads((tmp_path / "r" / "report.json").read_text())["config"]["prior_plants"] == 1
