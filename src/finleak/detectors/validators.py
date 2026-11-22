"""Checksum and format validators for financial identifiers.

These keep regex detectors precise: a 16-digit string is only reported as a
payment card if it passes the Luhn check, a 9-digit string is only a routing
number if it passes the ABA checksum, and so on.
"""

from __future__ import annotations

import re

_DIGITS = re.compile(r"\D")


def digits_only(value: str) -> str:
    return _DIGITS.sub("", value)


def luhn_valid(number: str) -> bool:
    """Return True if ``number`` (digits, separators allowed) passes Luhn."""
    digits = digits_only(number)
    if not 12 <= len(digits) <= 19:
        return False
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def luhn_check_digit(partial: str) -> str:
    """Compute the Luhn check digit to append to ``partial``."""
    digits = digits_only(partial)
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2 == 0:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return str((10 - total % 10) % 10)


def aba_routing_valid(number: str) -> bool:
    """ABA routing transit number checksum (3-7-1 weighting)."""
    digits = digits_only(number)
    if len(digits) != 9:
        return False
    weights = (3, 7, 1) * 3
    return sum(int(d) * w for d, w in zip(digits, weights, strict=False)) % 10 == 0


def aba_check_digit(first_eight: str) -> str:
    digits = digits_only(first_eight)
    if len(digits) != 8:
        raise ValueError("need exactly 8 digits")
    weights = (3, 7, 1, 3, 7, 1, 3, 7)
    s = sum(int(d) * w for d, w in zip(digits, weights, strict=False))
    return str((10 - s % 10) % 10)


def iban_valid(iban: str) -> bool:
    """ISO 13616 mod-97 check."""
    s = re.sub(r"\s", "", iban).upper()
    if not re.fullmatch(r"[A-Z]{2}\d{2}[A-Z0-9]{10,30}", s):
        return False
    rearranged = s[4:] + s[:4]
    numeric = "".join(str(int(c, 36)) for c in rearranged)
    return int(numeric) % 97 == 1


def ssn_plausible(ssn: str, *, allow_test_ranges: bool = True) -> bool:
    """Structural SSN check.

    Real SSNs never have area 000, 666, or 900-999, group 00, or serial 0000.
    The 9xx area is used by finleak's synthetic generator precisely because it
    is never issued, so by default it is accepted here (so planted synthetic
    values are detected). Set ``allow_test_ranges=False`` for strict checks.
    """
    digits = digits_only(ssn)
    if len(digits) != 9:
        return False
    area, group, serial = digits[:3], digits[3:5], digits[5:]
    if area in ("000", "666") or group == "00" or serial == "0000":
        return False
    if area.startswith("9") and not allow_test_ranges:
        return False
    return True


# =====================================================================
# Payment cards: issuer (IIN) ranges
# =====================================================================
_CARD_BRANDS: list[tuple[str, tuple[tuple[int, int], ...], tuple[int, ...]]] = [
    # (brand, ((prefix_low, prefix_high), ...) compared on the same number of leading digits, valid lengths)
    ("amex", ((34, 34), (37, 37)), (15,)),
    ("diners", ((300, 305), (36, 36), (38, 39)), (14, 15, 16, 17, 18, 19)),
    ("discover", ((6011, 6011), (644, 649), (65, 65), (622126, 622925)), (16, 17, 18, 19)),
    ("jcb", ((3528, 3589),), (16, 17, 18, 19)),
    ("mastercard", ((51, 55), (2221, 2720)), (16,)),
    ("visa", ((4, 4),), (13, 16, 19)),
    ("unionpay", ((62, 62),), (16, 17, 18, 19)),
    (
        "maestro",
        ((5018, 5018), (5020, 5020), (5038, 5038), (5893, 5893), (6304, 6304), (6759, 6759), (6761, 6763)),
        (12, 13, 14, 15, 16, 17, 18, 19),
    ),
    ("rupay", ((60, 60), (65, 65), (81, 82), (508, 508)), (16,)),
    ("mir", ((2200, 2204),), (16, 17, 18, 19)),
]


def card_brand(number: str) -> str | None:
    """Return the card network for a PAN (by IIN prefix and length), or None if unrecognised."""
    digits = digits_only(number)
    for brand, ranges, lengths in _CARD_BRANDS:
        if len(digits) not in lengths:
            continue
        for lo, hi in ranges:
            n = len(str(lo))
            if lo <= int(digits[:n]) <= hi:
                return brand
    return None


def card_number_valid(number: str) -> bool:
    """Luhn check plus a recognised issuer prefix and length for that network."""
    return luhn_valid(number) and card_brand(number) is not None


# =====================================================================
# Shared helpers
# =====================================================================
def _alnum_upper(value: str) -> str:
    return re.sub(r"[\s\-.]", "", value).upper()


def _luhn_sum_ok(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def _mod97_10(value: str) -> bool:
    """ISO 7064 MOD 97-10 over an alphanumeric string (letters A=10 ... Z=35)."""
    return int("".join(str(int(c, 36)) for c in value)) % 97 == 1


# =====================================================================
# US bank and tax identifiers
# =====================================================================
_ABA_PREFIXES = set(range(0, 13)) | set(range(21, 33)) | set(range(61, 73)) | {80}


def aba_routing_strict(number: str) -> bool:
    """ABA checksum plus a valid Federal Reserve routing-symbol prefix (00-12, 21-32, 61-72, 80)."""
    digits = digits_only(number)
    return aba_routing_valid(digits) and int(digits[:2]) in _ABA_PREFIXES


_EIN_PREFIXES = (
    set(range(1, 7))
    | set(range(10, 17))
    | set(range(20, 28))
    | set(range(30, 49))
    | set(range(50, 69))
    | set(range(71, 78))
    | set(range(80, 89))
    | set(range(90, 96))
    | {98, 99}
)


def ein_valid(ein: str) -> bool:
    """US Employer Identification Number: 9 digits with an IRS-assigned campus prefix."""
    digits = digits_only(ein)
    return len(digits) == 9 and int(digits[:2]) in _EIN_PREFIXES


_ITIN_GROUPS = set(range(50, 66)) | set(range(70, 89)) | set(range(90, 93)) | set(range(94, 100))


def itin_valid(itin: str) -> bool:
    """US Individual Taxpayer Identification Number: 9XX-GG-XXXX with an ITIN group range."""
    digits = digits_only(itin)
    return len(digits) == 9 and digits[0] == "9" and int(digits[3:5]) in _ITIN_GROUPS


# =====================================================================
# International bank identifiers
# =====================================================================
#: Official IBAN lengths per country (SWIFT IBAN registry).
IBAN_LENGTHS = {
    "AD": 24,
    "AE": 23,
    "AL": 28,
    "AT": 20,
    "AZ": 28,
    "BA": 20,
    "BE": 16,
    "BG": 22,
    "BH": 22,
    "BR": 29,
    "BY": 28,
    "CH": 21,
    "CR": 22,
    "CY": 28,
    "CZ": 24,
    "DE": 22,
    "DK": 18,
    "DO": 28,
    "EE": 20,
    "EG": 29,
    "ES": 24,
    "FI": 18,
    "FO": 18,
    "FR": 27,
    "GB": 22,
    "GE": 22,
    "GI": 23,
    "GL": 18,
    "GR": 27,
    "GT": 28,
    "HR": 21,
    "HU": 28,
    "IE": 22,
    "IL": 23,
    "IQ": 23,
    "IS": 26,
    "IT": 27,
    "JO": 30,
    "KW": 30,
    "KZ": 20,
    "LB": 28,
    "LC": 32,
    "LI": 21,
    "LT": 20,
    "LU": 20,
    "LV": 21,
    "MC": 27,
    "MD": 24,
    "ME": 22,
    "MK": 19,
    "MR": 27,
    "MT": 31,
    "MU": 30,
    "NL": 18,
    "NO": 15,
    "PK": 24,
    "PL": 28,
    "PS": 29,
    "PT": 25,
    "QA": 29,
    "RO": 24,
    "RS": 22,
    "SA": 24,
    "SC": 31,
    "SE": 24,
    "SI": 19,
    "SK": 24,
    "SM": 27,
    "ST": 25,
    "SV": 28,
    "TL": 23,
    "TN": 24,
    "TR": 26,
    "UA": 29,
    "VA": 22,
    "VG": 24,
    "XK": 20,
}


def iban_strict(iban: str) -> bool:
    """mod-97 check plus the registered length for the country (unknown countries: mod-97 only)."""
    s = _alnum_upper(iban)
    expected = IBAN_LENGTHS.get(s[:2])
    return iban_valid(s) and (expected is None or len(s) == expected)


_ISO_COUNTRIES = set(
    "AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW "
    "BY BZ CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI "
    "FJ FK FM FO FR GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN "
    "IO IQ IR IS IT JE JM JO JP KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME "
    "MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF "
    "PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV "
    "SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS XK "
    "YE YT ZA ZM ZW".split()
)


def swift_bic_valid(bic: str) -> bool:
    """SWIFT/BIC: 4-letter institution, ISO 3166 country, 2-char location, optional 3-char branch."""
    s = _alnum_upper(bic)
    return bool(re.fullmatch(r"[A-Z]{4}[A-Z]{2}[A-Z0-9]{2}([A-Z0-9]{3})?", s)) and s[4:6] in _ISO_COUNTRIES


def clabe_valid(clabe: str) -> bool:
    """Mexican CLABE interbank account number: 18 digits, weights 3-7-1 mod 10."""
    digits = digits_only(clabe)
    if len(digits) != 18:
        return False
    weights = (3, 7, 1) * 6
    total = sum((int(d) * w) % 10 for d, w in zip(digits[:17], weights, strict=False))
    return (10 - total % 10) % 10 == int(digits[17])


def ifsc_valid(code: str) -> bool:
    """Indian Financial System Code: 4-letter bank code, a zero, then a 6-character branch code."""
    return bool(re.fullmatch(r"[A-Z]{4}0[A-Z0-9]{6}", _alnum_upper(code)))


# =====================================================================
# Securities and legal-entity identifiers
# =====================================================================
def isin_valid(isin: str) -> bool:
    """ISO 6166 ISIN: 2-letter country, 9 alphanumerics, Luhn check digit over the expanded digits."""
    s = _alnum_upper(isin)
    if not re.fullmatch(r"[A-Z]{2}[A-Z0-9]{9}\d", s):
        return False
    return _luhn_sum_ok("".join(str(int(c, 36)) for c in s))


def _cusip_value(c: str) -> int:
    if c.isdigit():
        return int(c)
    if c.isalpha():
        return ord(c) - 55
    return {"*": 36, "@": 37, "#": 38}[c]


def cusip_valid(cusip: str) -> bool:
    """CUSIP: 8 characters plus a modulus-10 'double-add-double' check digit."""
    s = _alnum_upper(cusip)
    if not re.fullmatch(r"[0-9A-Z*@#]{8}\d", s):
        return False
    total = 0
    for i, c in enumerate(s[:8]):
        v = _cusip_value(c)
        if i % 2 == 1:
            v *= 2
        total += v // 10 + v % 10
    return (10 - total % 10) % 10 == int(s[8])


def sedol_valid(sedol: str) -> bool:
    """UK SEDOL: 6 characters (no vowels) plus a weighted (1,3,1,7,3,9) mod-10 check digit."""
    s = _alnum_upper(sedol)
    if not re.fullmatch(r"[0-9B-DF-HJ-NP-TV-Z]{6}\d", s):
        return False
    weights = (1, 3, 1, 7, 3, 9, 1)
    return sum(int(c, 36) * w for c, w in zip(s, weights, strict=False)) % 10 == 0


def lei_valid(lei: str) -> bool:
    """ISO 17442 Legal Entity Identifier: 18 alphanumerics plus 2 check digits (ISO 7064 MOD 97-10)."""
    s = _alnum_upper(lei)
    return bool(re.fullmatch(r"[A-Z0-9]{18}\d{2}", s)) and _mod97_10(s)


def figi_valid(figi: str) -> bool:
    """Financial Instrument Global Identifier: BBG-style prefix, 8 consonants/digits, modified Luhn check."""
    s = _alnum_upper(figi)
    if not re.fullmatch(r"[B-DF-HJ-NP-TV-Z]{2}G[B-DF-HJ-NP-TV-Z0-9]{8}\d", s):
        return False
    if s[:2] in ("BS", "BM", "GG", "GB", "GH", "KY", "VG"):
        return False
    total = 0
    for i, c in enumerate(s[:11]):
        v = int(c, 36)
        if i % 2 == 1:
            v *= 2
        total += sum(int(d) for d in str(v))
    return (10 - total % 10) % 10 == int(s[11])


# =====================================================================
# International personal tax / national identifiers
# =====================================================================
def ca_sin_valid(sin: str) -> bool:
    """Canadian Social Insurance Number: 9 digits, Luhn; first digit 8 (business numbers) is excluded."""
    digits = digits_only(sin)
    return len(digits) == 9 and digits[0] != "8" and _luhn_sum_ok(digits)


def uk_nino_valid(nino: str) -> bool:
    """UK National Insurance number: HMRC prefix rules, 6 digits, suffix A-D."""
    s = _alnum_upper(nino)
    if not re.fullmatch(r"[A-CEGHJ-PR-TW-Z][A-CEGHJ-NPR-TW-Z]\d{6}[A-D]", s):
        return False
    return s[:2] not in ("BG", "GB", "NK", "KN", "TN", "NT", "ZZ")


def in_pan_valid(pan: str) -> bool:
    """Indian Permanent Account Number: AAAAA9999A with a valid holder-type 4th character."""
    return bool(re.fullmatch(r"[A-Z]{3}[ABCFGHJLPT][A-Z]\d{4}[A-Z]", _alnum_upper(pan)))


_VERHOEFF_D = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
    [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
    [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
    [4, 0, 1, 2, 3, 9, 5, 6, 7, 8],
    [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
    [6, 5, 9, 8, 7, 1, 0, 4, 3, 2],
    [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
    [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
    [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
]
_VERHOEFF_P = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
    [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
    [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
    [9, 4, 5, 3, 1, 2, 6, 8, 7, 0],
    [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
    [2, 7, 9, 3, 8, 0, 6, 4, 1, 5],
    [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
]
_VERHOEFF_INV = [0, 4, 3, 2, 1, 5, 6, 7, 8, 9]


def verhoeff_valid(number: str) -> bool:
    c = 0
    for i, ch in enumerate(reversed(digits_only(number))):
        c = _VERHOEFF_D[c][_VERHOEFF_P[i % 8][int(ch)]]
    return c == 0


def verhoeff_check_digit(partial: str) -> str:
    c = 0
    for i, ch in enumerate(reversed(digits_only(partial))):
        c = _VERHOEFF_D[c][_VERHOEFF_P[(i + 1) % 8][int(ch)]]
    return str(_VERHOEFF_INV[c])


def in_aadhaar_valid(number: str) -> bool:
    """Indian Aadhaar number: 12 digits, first digit 2-9, Verhoeff checksum."""
    digits = digits_only(number)
    return len(digits) == 12 and digits[0] in "23456789" and verhoeff_valid(digits)


def au_tfn_valid(tfn: str) -> bool:
    """Australian Tax File Number: 9 digits, weighted mod 11."""
    digits = digits_only(tfn)
    if len(digits) != 9:
        return False
    weights = (1, 4, 3, 7, 5, 8, 6, 9, 10)
    return sum(int(d) * w for d, w in zip(digits, weights, strict=False)) % 11 == 0


def au_abn_valid(abn: str) -> bool:
    """Australian Business Number: 11 digits, subtract 1 from the first, weighted mod 89."""
    digits = [int(d) for d in digits_only(abn)]
    if len(digits) != 11 or digits[0] == 0:
        return False
    digits[0] -= 1
    weights = (10, 1, 3, 5, 7, 9, 11, 13, 15, 17, 19)
    return sum(d * w for d, w in zip(digits, weights, strict=False)) % 89 == 0


def br_cpf_valid(cpf: str) -> bool:
    """Brazilian CPF: 11 digits with two mod-11 check digits (repeated-digit numbers are invalid)."""
    d = [int(c) for c in digits_only(cpf)]
    if len(d) != 11 or len(set(d)) == 1:
        return False
    for n in (9, 10):
        s = sum(d[i] * (n + 1 - i) for i in range(n))
        if (s * 10 % 11) % 10 != d[n]:
            return False
    return True


_DNI_LETTERS = "TRWAGMYFPDXBNJZSQVHLCKE"


def es_dni_nie_valid(value: str) -> bool:
    """Spanish DNI (8 digits + letter) or NIE (X/Y/Z + 7 digits + letter), mod-23 control letter."""
    s = _alnum_upper(value)
    m = re.fullmatch(r"([XYZ]?)(\d{7,8})([A-Z])", s)
    if not m:
        return False
    prefix, num, letter = m.groups()
    if prefix:
        if len(num) != 7:
            return False
        num = str("XYZ".index(prefix)) + num
    elif len(num) != 8:
        return False
    return _DNI_LETTERS[int(num) % 23] == letter


# =====================================================================
# Crypto-asset addresses
# =====================================================================
_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def _base58check_ok(addr: str) -> bool:
    import hashlib

    n = 0
    for c in addr:
        i = _B58.find(c)
        if i < 0:
            return False
        n = n * 58 + i
    raw = n.to_bytes(25, "big") if n.bit_length() <= 200 else b""
    if len(raw) != 25:
        return False
    payload, checksum = raw[:-4], raw[-4:]
    return hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4] == checksum


_BECH32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def _bech32_polymod(values: list[int]) -> int:
    gen = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
    chk = 1
    for v in values:
        b = chk >> 25
        chk = (chk & 0x1FFFFFF) << 5 ^ v
        for i in range(5):
            chk ^= gen[i] if (b >> i) & 1 else 0
    return chk


def _bech32_ok(addr: str) -> bool:
    if addr.lower() != addr and addr.upper() != addr:
        return False
    addr = addr.lower()
    hrp, _, data = addr.rpartition("1")
    if hrp not in ("bc", "tb") or len(data) < 6 or any(c not in _BECH32 for c in data):
        return False
    values = [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp] + [_BECH32.index(c) for c in data]
    return _bech32_polymod(values) in (1, 0x2BC830A3)  # bech32 (v0) or bech32m (v1+)


def btc_address_valid(addr: str) -> bool:
    """Bitcoin address: Base58Check (legacy P2PKH/P2SH) or Bech32/Bech32m (SegWit/Taproot)."""
    addr = addr.strip()
    if addr[:1] in ("1", "3") and 25 <= len(addr) <= 35:
        return _base58check_ok(addr) and _b58_version_ok(addr)
    if addr.lower().startswith(("bc1", "tb1")):
        return _bech32_ok(addr)
    return False


def _b58_version_ok(addr: str) -> bool:
    n = 0
    for c in addr:
        n = n * 58 + _B58.index(c)
    version = n.to_bytes(25, "big")[0]
    return version in (0x00, 0x05)


def eth_address_valid(addr: str) -> bool:
    """Ethereum address format (0x + 40 hex). EIP-55 mixed-case checksum needs Keccak, which the
    standard library lacks, so mixed-case addresses are accepted on format alone."""
    return bool(re.fullmatch(r"0x[0-9a-fA-F]{40}", addr.strip()))
