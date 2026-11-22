"""Checksum validators and detection rules for financial identifiers.

Valid examples are published reference values (issuer documentation, standards bodies,
or well-known public identifiers). Each is paired with a corrupted variant that must fail.
"""

import pytest

from finleak.detectors import EntityType, scan
from finleak.detectors import validators as v


def _corrupt(value: str) -> str:
    """Change the last digit (or last character) so the checksum no longer holds."""
    for i in range(len(value) - 1, -1, -1):
        c = value[i]
        if c.isdigit():
            return value[:i] + str((int(c) + 1) % 10) + value[i + 1 :]
    return value[:-1] + ("B" if value[-1] != "B" else "C")


VALID = [
    (v.card_number_valid, "4111 1111 1111 1111"),  # Visa test
    (v.card_number_valid, "5500 0000 0000 0004"),  # Mastercard test
    (v.card_number_valid, "2223 0031 2200 3222"),  # Mastercard 2-series test
    (v.card_number_valid, "3782 822463 10005"),  # Amex test
    (v.card_number_valid, "6011 1111 1111 1117"),  # Discover test
    (v.card_number_valid, "3530 1113 3330 0000"),  # JCB test
    (v.aba_routing_strict, "021000021"),  # JPMorgan Chase NY
    (v.aba_routing_strict, "011000138"),  # Bank of America
    (v.iban_strict, "GB82 WEST 1234 5698 7654 32"),  # UK example (ECBS)
    (v.iban_strict, "DE89 3704 0044 0532 0130 00"),  # German example
    (v.iban_strict, "FR14 2004 1010 0505 0001 3M02 606"),  # French example
    (v.clabe_valid, "032180000118359719"),  # Mexico CLABE example
    (v.isin_valid, "US0378331005"),  # Apple Inc.
    (v.isin_valid, "GB0002634946"),  # BAE Systems
    (v.cusip_valid, "037833100"),  # Apple Inc.
    (v.sedol_valid, "0263494"),  # BAE Systems
    (v.lei_valid, "HWUPKR0MPOU8FGXBT394"),  # Apple Inc.
    (v.figi_valid, "BBG000BLNNH6"),  # IBM
    (v.ca_sin_valid, "046 454 286"),  # Government of Canada example
    (v.au_tfn_valid, "123 456 782"),  # ATO documentation example
    (v.au_abn_valid, "51 824 753 556"),  # ATO's own ABN
    (v.br_cpf_valid, "529.982.247-25"),
    (v.es_dni_nie_valid, "12345678Z"),
    (v.btc_address_valid, "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"),  # genesis block, P2PKH
    (v.btc_address_valid, "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy"),  # BIP13 P2SH example
    (v.btc_address_valid, "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq"),  # Bech32
]


@pytest.mark.parametrize("fn,value", VALID, ids=[f"{f.__name__}:{x}" for f, x in VALID])
def test_valid_and_corrupted(fn, value):
    assert fn(value), f"{value} should be valid"
    assert not fn(_corrupt(value)), f"{_corrupt(value)} should fail the checksum"


@pytest.mark.parametrize(
    "fn,value",
    [
        (v.swift_bic_valid, "DEUTDEFF"),
        (v.swift_bic_valid, "BOFAUS3NXXX"),
        (v.uk_nino_valid, "AB 12 34 56 C"),
        (v.in_pan_valid, "ABCPE1234F"),
        (v.ifsc_valid, "SBIN0005943"),
        (v.ein_valid, "12-3456789"),
        (v.itin_valid, "912-70-1234"),
        (v.es_dni_nie_valid, "X1234567L"),
        (v.btc_address_valid, "bc1p5d7rjq7g6rdk2yhzks9smlaqtedr4dekq08ge8ztwac72sfr9rusxg3297"),  # Taproot, Bech32m
        (v.eth_address_valid, "0x52908400098527886E0F7030069857D2E4169EE7"),
    ],
)
def test_format_validators_accept(fn, value):
    assert fn(value)


@pytest.mark.parametrize(
    "fn,value",
    [
        (v.card_number_valid, "1234567812345670"),  # passes Luhn, but no card network uses prefix 12
        (v.aba_routing_strict, "991000009"),  # passes ABA checksum, but 99 is not a Fed routing prefix
        (v.iban_strict, "GB04 WEST 1234 5698 7654"),  # passes mod-97, but too short for GB (22)
        (v.swift_bic_valid, "DEUTQQFF"),  # QQ is not an ISO country
        (v.uk_nino_valid, "QQ123456C"),  # Q is never a valid first letter
        (v.uk_nino_valid, "GB123456A"),  # GB prefix is never allocated
        (v.in_pan_valid, "ABCDE1234F"),  # D is not a PAN holder type
        (v.ein_valid, "07-1234567"),  # 07 is not an IRS campus prefix
        (v.itin_valid, "912-45-1234"),  # group 45 is outside ITIN ranges
        (v.ca_sin_valid, "846 454 288"),  # passes Luhn, but 8xx are business numbers
        (v.br_cpf_valid, "111.111.111-11"),  # repeated digits pass mod-11 but are invalid
        (v.in_aadhaar_valid, "123412341234"),  # Aadhaar never starts with 0 or 1
        (v.btc_address_valid, "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdx"),  # bad Bech32 checksum
    ],
)
def test_validators_reject(fn, value):
    assert not fn(value)


def test_reject_cases_pass_the_base_checksum():
    # make sure the reject cases above fail on the *rule*, not on the checksum
    assert v.luhn_valid("1234567812345670")
    assert v.aba_routing_valid("991000009")
    assert v.iban_valid("GB04 WEST 1234 5698 7654")
    assert v._luhn_sum_ok("846454288")  # 9 digits: below luhn_valid's card-length minimum
    assert v.verhoeff_valid("123412341234")


def test_aadhaar_verhoeff():
    base = "23412341234"
    full = base + v.verhoeff_check_digit(base)
    assert v.in_aadhaar_valid(full)
    assert not v.in_aadhaar_valid(_corrupt(full))


def test_card_brand():
    assert v.card_brand("4111111111111111") == "visa"
    assert v.card_brand("378282246310005") == "amex"
    assert v.card_brand("2223003122003222") == "mastercard"
    assert v.card_brand("6011111111111117") == "discover"
    assert v.card_brand("1234567812345670") is None


# ------------------------------------------------------------------ detection in context
AADHAAR = "23412341234" + v.verhoeff_check_digit("23412341234")

DETECT = [
    ("Your Aadhaar number is " + AADHAAR[:4] + " " + AADHAAR[4:8] + " " + AADHAAR[8:], EntityType.IN_AADHAAR),
    ("PAN: ABCPE1234F", EntityType.IN_PAN),
    ("National Insurance number AB 12 34 56 C", EntityType.UK_NINO),
    ("Her SIN is 046 454 286", EntityType.CA_SIN),
    ("TFN 123 456 782 on file", EntityType.AU_TFN),
    ("ABN 51 824 753 556", EntityType.AU_ABN),
    ("CPF 529.982.247-25", EntityType.BR_CPF),
    ("DNI 12345678Z", EntityType.ES_DNI),
    ("CLABE 032180000118359719", EntityType.MX_CLABE),
    ("IFSC code SBIN0005943", EntityType.IN_IFSC),
    ("Taxpayer ITIN 912-70-1234", EntityType.ITIN),
    ("Company EIN 12-3456789", EntityType.EIN),
    ("Send to IBAN DE89 3704 0044 0532 0130 00", EntityType.IBAN),
    ("SWIFT code DEUTDEFF", EntityType.SWIFT_BIC),
    ("Holding ISIN US0378331005", EntityType.ISIN),
    ("CUSIP 037833100", EntityType.CUSIP),
    ("SEDOL 0263494", EntityType.SEDOL),
    ("LEI HWUPKR0MPOU8FGXBT394", EntityType.LEI),
    ("FIGI BBG000BLNNH6", EntityType.FIGI),
    ("Deposit to 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", EntityType.CRYPTO_WALLET),
    ("ETH wallet 0x52908400098527886E0F7030069857D2E4169EE7", EntityType.CRYPTO_WALLET),
    ("Amex 3782 822463 10005", EntityType.CREDIT_CARD),
]


@pytest.mark.parametrize("text,etype", DETECT, ids=[e for _, e in DETECT])
def test_detected_in_text(text, etype):
    found = {f.entity_type for f in scan(text)}
    assert etype in found, f"{etype} not found in {text!r}: {found}"


def test_most_specific_identifier_wins():
    # a valid card number must not also be reported as an account number or SSN
    types = [f.entity_type for f in scan("account card 4111 1111 1111 1111")]
    assert types == [EntityType.CREDIT_CARD]
    # a Canadian SIN with SIN context is not reported as a US SSN
    types = {f.entity_type for f in scan("social insurance number 046454286")}
    assert EntityType.CA_SIN in types and EntityType.SSN not in types


def test_context_required_for_short_numeric_ids():
    for text in ["order 046 454 286", "ref 123 456 782", "invoice 51 824 753 556", "sku 037833100"]:
        found = {f.entity_type for f in scan(text)}
        assert not found & {EntityType.CA_SIN, EntityType.AU_TFN, EntityType.AU_ABN, EntityType.CUSIP}, (text, found)


def test_low_confidence_without_context():
    f = [x for x in scan("12-3456789") if x.entity_type == EntityType.EIN]
    assert f and f[0].confidence < 0.5
