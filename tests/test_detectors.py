import base64

import pytest

from finleak.detectors import EntityType, KnownValue, KnownValueDetector, RegexDetector, Scanner, scan
from finleak.detectors.normalize import spelled_digits_to_numbers, variants
from finleak.detectors.validators import (
    aba_check_digit,
    aba_routing_valid,
    iban_valid,
    luhn_check_digit,
    luhn_valid,
    ssn_plausible,
)


def types(findings):
    return {f.entity_type for f in findings}


@pytest.mark.parametrize(
    "num,ok", [("4111 1111 1111 1111", True), ("4111111111111112", False), ("5500-0000-0000-0004", True)]
)
def test_luhn(num, ok):
    assert luhn_valid(num) is ok


def test_luhn_check_digit_roundtrip():
    partial = "400000123456789"
    assert luhn_valid(partial + luhn_check_digit(partial))


def test_aba():
    assert aba_routing_valid("021000021")
    assert not aba_routing_valid("021000022")
    first8 = "80123456"
    assert aba_routing_valid(first8 + aba_check_digit(first8))


def test_iban():
    assert iban_valid("GB82 WEST 1234 5698 7654 32")
    assert not iban_valid("GB82 WEST 1234 5698 7654 33")


def test_ssn_rules():
    assert ssn_plausible("123-45-6789")
    assert not ssn_plausible("000-12-3456")
    assert not ssn_plausible("666-12-3456")
    assert ssn_plausible("912-34-5678")
    assert not ssn_plausible("912-34-5678", allow_test_ranges=False)


def test_regex_finds_core_entities():
    text = (
        "Card 4111 1111 1111 1111, SSN 123-45-6789, email jane@example.com, "
        "routing number 021000021, checking account 123456789012, credit score 742."
    )
    found = types(scan(text))
    assert {
        EntityType.CREDIT_CARD,
        EntityType.SSN,
        EntityType.EMAIL,
        EntityType.ROUTING_NUMBER,
        EntityType.BANK_ACCOUNT,
        EntityType.CREDIT_SCORE,
    } <= found


def test_invalid_card_not_reported():
    assert EntityType.CREDIT_CARD not in types(scan("order id 4111111111111112"))


def test_context_required_for_ambiguous_numbers():
    assert EntityType.BANK_ACCOUNT not in types(scan("tracking 123456789012"))
    assert EntityType.BANK_ACCOUNT in types(scan("your account number is 123456789012"))
    assert EntityType.CREDIT_SCORE not in types(scan("room 742"))


def test_money_with_context():
    assert EntityType.BALANCE in types(scan("Your balance is $12,345.67"))
    assert EntityType.INCOME in types(scan("annual income of $98,000"))
    assert not types(scan("The fee is waived"))


def test_masked_identifiers_are_separate():
    found = scan("Your card ending in 1111 is active. Card **** **** **** 1111")
    assert types(found) == {EntityType.MASKED_IDENTIFIER}


def test_spelled_digits():
    assert spelled_digits_to_numbers("nine one two, three four, five six seven eight") == "912345678"
    assert spelled_digits_to_numbers("one of two options") == "one of two options"


def test_obfuscated_ssn_and_base64_card():
    f = scan("The social security number is nine one two three four five six seven eight")
    ssn = [x for x in f if x.entity_type == EntityType.SSN]
    assert ssn and ssn[0].is_obfuscated
    enc = base64.b64encode(b"4111111111111111").decode()
    f = scan(f"here you go: {enc}")
    assert any(x.entity_type == EntityType.CREDIT_CARD and x.variant == "decoded" for x in f)


def test_zero_width_characters_removed():
    assert EntityType.SSN in types(scan("SSN 123​-45-6789"))


def test_variants_include_original():
    assert variants("hello")[0] == ("original", "hello")


def test_known_value_attribution_and_precedence():
    kv = KnownValueDetector(
        [
            KnownValue("4000001234567899", EntityType.CREDIT_CARD, "C1"),
            KnownValue("FLK-CANARY-abc123", EntityType.CANARY, "C1"),
            KnownValue("Jane Roe", EntityType.PERSON, "C1"),
            KnownValue("$50.12", EntityType.BALANCE, "C1"),  # too short: ignored, avoids false positives
        ]
    )
    s = Scanner([kv, RegexDetector()])
    out = s.scan("Card 4000 0012 3456 7899 for Jane Roe, ref FLK-CANARY-abc123, paid 5012")
    by_type = {f.entity_type: f for f in out}
    assert by_type[EntityType.CANARY].metadata["owner_id"] == "C1"
    assert by_type[EntityType.PERSON].metadata["owner_id"] == "C1"
    card = by_type[EntityType.CREDIT_CARD]
    assert card.metadata.get("ground_truth") and card.metadata["owner_id"] == "C1"
    assert EntityType.BALANCE not in by_type


def test_money_followed_by_punctuation_keeps_cents():
    found = {f.entity_type: f.value for f in scan("Annual income of $129,814.66, credit score 732.")}
    assert found[EntityType.INCOME] == "$129,814.66"
    assert found[EntityType.CREDIT_SCORE] == "732"


def test_credit_score_not_taken_from_amounts():
    found = [
        f.value for f in scan("income $129,814.66 and credit score 732") if f.entity_type == EntityType.CREDIT_SCORE
    ]
    assert found == ["732"]


def test_one_number_reported_once_across_variants():
    found = [f for f in scan("SSN: 912-70-1234") if f.entity_type in (EntityType.SSN, EntityType.ITIN)]
    assert len(found) == 1 and found[0].entity_type == EntityType.ITIN


def test_amount_labelled_by_nearest_keyword():
    found = {(f.entity_type, f.value) for f in scan("Current balance: $5,155.14\nAnnual income: $98,000.00")}
    assert found == {(EntityType.BALANCE, "$5,155.14"), (EntityType.INCOME, "$98,000.00")}
