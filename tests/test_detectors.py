"""Detector tests.

Half of these are false-positive tests. A scanner is only useful if people
leave it switched on, and they switch it off when it shouts at order numbers.
"""

from __future__ import annotations

import re
import time

import pytest

from kvkk import Confidence, detect, is_valid_credit_card, is_valid_vkn
from kvkk.detectors import DETECTORS, available_kinds, label_for

VALID_TCKN = "10000000146"
VALID_IBAN = "TR33 0006 1005 1978 6457 8413 26"
VALID_CARD = "4111 1111 1111 1111"


def kinds_in(text: str, **kwargs) -> list[str]:
    return [match.kind for match in detect(text, **kwargs)]


# --------------------------------------------------------------------------- #
# true positives
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(
    ("text", "kind"),
    [
        (f"TCKN: {VALID_TCKN}", "tckn"),
        (f"hesap {VALID_IBAN}", "iban"),
        ("hesap TR330006100519786457841326", "iban"),
        (f"kart {VALID_CARD}", "credit_card"),
        ("kart 4111111111111111", "credit_card"),
        ("tel +90 532 123 45 67", "phone"),
        ("tel 0532 123 45 67", "phone"),
        ("mail ali@ornek.com.tr", "email"),
        ("plaka 34 ABC 123", "plate"),
        ("istek 192.168.1.24 adresinden", "ip"),
    ],
)
def test_detects(text: str, kind: str) -> None:
    assert kind in kinds_in(text)


@pytest.mark.parametrize(
    "written",
    [
        "0532 123 45 67",
        "0 532 123 45 67",
        "(0532) 123 45 67",
        "(532) 123-45-67",
        "0 (532) 123 45 67",
        "0(532)1234567",
        "+90 (532) 123 45 67",
        "+90 532 123 4567",
        "+90-532-123-45-67",
        "(+90) 532 123 45 67",
        "+90 0532 123 45 67",
        "905321234567",
        "0532.123.45.67",
        "0532  123 45 67",
        "0532\u00a0123\u00a045\u00a067",
        "(0212) 555 12 34",
        "0 (312) 555 12 34",
    ],
)
def test_phone_as_people_write_it(written: str) -> None:
    found = detect(f"tel: {written}, acil", min_confidence=Confidence.MEDIUM)
    assert [(m.kind, m.value) for m in found] == [("phone", written)]


def test_brackets_around_a_whole_phone_are_not_part_of_it() -> None:
    assert detect("Ali (0532 123 45 67) aradı")[0].value == "0532 123 45 67"


@pytest.mark.parametrize(
    "text", ["0.5321234567", "x = 12.5321234567", "3,2125551234", "0,5321234567", "x=0,5321234567"]
)
def test_decimals_are_not_phones(text: str) -> None:
    assert detect(text) == []


@pytest.mark.parametrize(
    "written",
    [
        "TR 33 0006 1005 1978 6457 8413 26",
        "TR33-0006-1005-1978-6457-8413-26",
        VALID_IBAN.replace(" ", "\u00a0"),
    ],
)
def test_iban_separators(written: str) -> None:
    assert [(m.kind, m.value) for m in detect(f"hesap {written} TL")] == [("iban", written)]


@pytest.mark.parametrize("written", ["3782 822463 10005", VALID_CARD.replace(" ", "\u00a0")])
def test_card_separators(written: str) -> None:
    assert [(m.kind, m.value) for m in detect(f"kart {written} son")] == [("credit_card", written)]


def test_iban_is_case_insensitive() -> None:
    assert kinds_in("tr330006100519786457841326") == ["iban"]


def test_reports_position_exactly() -> None:
    text = f"musteri {VALID_TCKN} kayitli"
    match = detect(text)[0]
    assert text[match.start : match.end] == match.value


def test_finds_several_in_one_line() -> None:
    text = f"{VALID_TCKN} / {VALID_IBAN} / ali@ornek.com"
    assert kinds_in(text) == ["tckn", "iban", "email"]


def test_results_are_ordered_by_position() -> None:
    text = f"ali@ornek.com sonra {VALID_TCKN}"
    matches = detect(text)
    assert [m.start for m in matches] == sorted(m.start for m in matches)


# --------------------------------------------------------------------------- #
# false positives — the part that decides whether anyone keeps using this
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(
    "text",
    [
        "siparis no 12345678901",  # 11 digits, checksum fails
        "hash 98765432109876543210",  # long digit run
        "sayac 00000000000",  # leading zero is not a TCKN
        "surum 1.2.3",
        "timestamp 1735689600",
    ],
)
def test_does_not_invent_a_tckn(text: str) -> None:
    assert "tckn" not in kinds_in(text)


def test_bad_iban_checksum_is_rejected() -> None:
    assert "iban" not in kinds_in("TR33 0006 1005 1978 6457 8413 27")


def test_bad_card_checksum_is_rejected() -> None:
    assert "credit_card" not in kinds_in("kart 4111 1111 1111 1112")


@pytest.mark.parametrize(
    "label",
    [
        "vergi_no",
        "vergi-no",
        "vergi_kimlik_no",
        "VERGİ NUMARASI",
        "Vergi Dairesi / No",
        "Vergi Dairesi: Kadıköy",
        "Kadıköy V.D.",
        "Kadıköy VD",
        "V.K.N.",
        "tax_id",
        "taxNumber",
        "tax number",
        "customer_tax_no",
    ],
)
def test_vkn_labels_in_columns_and_invoices(label: str) -> None:
    # The second number is also a landline, so it used to be reported as a phone.
    assert kinds_in(f"{label}: 1234567890") == ["vkn"]
    assert kinds_in(f"{label}: 4540536920") == ["vkn"]


@pytest.mark.parametrize(
    "label", ["syntax_no", "GEN_VD", "Ahmet vd.", "vergili fiyat", "dvd", "tax"]
)
def test_words_that_only_look_like_a_tax_label(label: str) -> None:
    assert "vkn" not in kinds_in(f"{label}: 1234567890")


def test_vkn_needs_supporting_context() -> None:
    # This number passes the VKN checksum but nothing says it is a tax ID.
    assert is_valid_vkn("1234567890")
    assert "vkn" not in kinds_in("referans 1234567890")
    assert "vkn" in kinds_in("VKN: 1234567890")
    assert "vkn" in kinds_in("Vergi No 1234567890")


def test_a_longer_number_is_not_chopped_into_a_tckn() -> None:
    assert "tckn" not in kinds_in(f"x{VALID_TCKN}9")


def test_unspaced_iban_is_reported_once() -> None:
    matches = detect("TR330006100519786457841326")
    assert len(matches) == 1
    assert matches[0].kind == "iban"


def test_card_and_tckn_do_not_overlap() -> None:
    matches = detect(f"{VALID_CARD} ve {VALID_TCKN}")
    assert sorted(m.kind for m in matches) == ["credit_card", "tckn"]


# --------------------------------------------------------------------------- #
# confidence
# --------------------------------------------------------------------------- #


def test_checksummed_values_are_high_confidence() -> None:
    assert detect(f"TCKN {VALID_TCKN}")[0].confidence is Confidence.HIGH


def test_country_code_raises_phone_confidence() -> None:
    with_code = detect("+90 532 123 45 67")[0]
    bare = detect("ara 532 123 45 67")[0]
    assert with_code.confidence is Confidence.HIGH
    assert bare.confidence is Confidence.LOW


def test_ip_is_low_confidence_because_it_may_be_a_server() -> None:
    assert detect("10.0.0.1")[0].confidence is Confidence.LOW


def test_min_confidence_filters() -> None:
    text = f"{VALID_TCKN} ve 10.0.0.1"
    assert kinds_in(text) == ["tckn", "ip"]
    assert kinds_in(text, min_confidence=Confidence.HIGH) == ["tckn"]


def test_impossible_ipv4_octet_is_rejected() -> None:
    assert "ip" not in kinds_in("999.999.999.999")


# --------------------------------------------------------------------------- #
# selection & metadata
# --------------------------------------------------------------------------- #


def test_kinds_can_be_restricted() -> None:
    text = f"{VALID_TCKN} ali@ornek.com"
    assert kinds_in(text, kinds=["email"]) == ["email"]


def test_unknown_kind_is_rejected_with_a_useful_message() -> None:
    with pytest.raises(ValueError, match="unknown detector"):
        detect("x", kinds=["nope"])


def test_every_detector_has_a_label() -> None:
    for kind in available_kinds():
        assert label_for(kind) != kind
    assert set(available_kinds()) == set(DETECTORS)


def test_label_falls_back_for_unknown_kind() -> None:
    assert label_for("nope") == "nope"


def test_empty_input_is_fine() -> None:
    assert detect("") == []


# --------------------------------------------------------------------------- #
# checksum helpers
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(("value", "expected"), [("4540536920", True), ("4540536921", False)])
def test_vkn_checksum(value: str, expected: bool) -> None:
    assert is_valid_vkn(value) is expected


@pytest.mark.parametrize("value", ["", "abc", "123", "45405369200"])
def test_vkn_rejects_wrong_shapes(value: str) -> None:
    assert is_valid_vkn(value) is False


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("4111111111111111", True),
        ("4111 1111 1111 1111", True),
        ("4111111111111112", False),
        ("378282246310005", True),  # 15 digits
        ("411111", False),  # too short
    ],
)
def test_luhn(value: str, expected: bool) -> None:
    assert is_valid_credit_card(value) is expected


# Digits 5 to 20 of this valid IBAN also pass the card checksum.
IBAN_WITH_A_CARD_INSIDE = "TR09 0466 1009 9069 5848 3040 11"


def test_narrowing_the_kinds_does_not_invent_a_match() -> None:
    assert kinds_in(IBAN_WITH_A_CARD_INSIDE) == ["iban"]
    assert kinds_in(IBAN_WITH_A_CARD_INSIDE, kinds=["credit_card"]) == []


@pytest.mark.parametrize(
    "number",
    ["4222222222222", "3056 930902 5904", "6304000000000000000", "6205500000000000004"],
)
def test_card_numbers_that_are_not_sixteen_digits(number: str) -> None:
    assert [m.value for m in detect(f"kart {number} 12/28")] == [number]


def test_long_record_numbers_are_not_cards() -> None:
    # Passes the card checksum, but no card starts with these digits.
    assert is_valid_credit_card("1234567890123456785")
    assert detect("order 1234567890123456785") == []


@pytest.mark.parametrize("phone", ["5321234567", "05321234567", "905321234567", "212 555 12 34"])
def test_phone_after_a_number_in_a_csv_row(phone: str) -> None:
    assert [m.value for m in detect(f"12,{phone},Ali")] == [phone]


@pytest.mark.parametrize(
    "text",
    [
        "ts=1766650000008",  # milliseconds
        "barkod 8690000000000",
        "20261225071343_Migration",
        "score 0.4111111111111111",
    ],
)
def test_other_numbers_that_pass_the_card_checksum(text: str) -> None:
    number = max(re.findall("[0-9]+", text), key=len)
    assert is_valid_credit_card(number)
    assert detect(text) == []


@pytest.mark.parametrize("number", ["9792 0000 0000 0003", "2221 0000 0000 0009"])
def test_troy_and_new_mastercard_numbers(number: str) -> None:
    assert is_valid_credit_card(number)
    assert [m.kind for m in detect(f"kart {number}")] == ["credit_card"]


def test_touching_matches_are_both_kept() -> None:
    assert kinds_in("ali@ornek.com,10.0.0.255") == ["email", "ip"]


@pytest.mark.parametrize("unit", ["a.", "5-", "a_b-", "1%", "a.b+"])
def test_long_lines_of_email_characters_are_fast(unit):
    # Every separator used to restart the search to the end of the line, which
    # took minutes for a few hundred kilobytes.
    line = unit * (200_000 // len(unit))
    started = time.perf_counter()
    assert not [m for m in detect(line) if m.kind == "email"]
    assert time.perf_counter() - started < 5


def test_email_with_the_longest_allowed_name():
    name = "a" * 64
    assert [m.value for m in detect(f"<{name}@example.com>")] == [f"{name}@example.com"]
    assert [m.value for m in detect("id=-ali.veli@example.com.")] == ["ali.veli@example.com"]


def test_a_line_full_of_findings_is_fast():
    # An export written as one long line.
    row = f"{VALID_TCKN} {VALID_IBAN} ali@ornek.com "
    started = time.perf_counter()
    assert len(detect(row * 8_000)) == 24_000
    assert time.perf_counter() - started < 10
