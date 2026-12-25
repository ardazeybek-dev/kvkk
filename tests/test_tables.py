"""A CSV file names its columns once, far away from most of the rows."""

from __future__ import annotations

from pathlib import Path

import pytest

from kvkk import detect, mask_text, scan_file, scan_text

VKN = "1234567890"  # passes the checksum and is not a phone number


def table(header: str, row: str, rows: int = 50) -> str:
    return header + "\n" + "".join(row.format(i=i) + "\n" for i in range(rows))


@pytest.mark.parametrize(
    ("header", "row"),
    [
        ("firma,vergi_no,sehir", "Firma {i} Anonim Sirketi,1234567890,Ankara"),
        ("Firma;Şehir;Vergi No", "Firma {i} Anonim Şirketi;Ankara;1234567890"),
        ("tax_id\tname", "1234567890\tCompany number {i} of the list"),
        ('"firma","vkn"', '"Örnek {i}, Ticaret ve Sanayi A.Ş.","1234567890"'),
        ("sep=;\nfirma;vkn", "Firma {i} Anonim Sirketi;1234567890"),
    ],
)
def test_every_row_under_the_heading_is_found(header: str, row: str, tmp_path: Path) -> None:
    text = table(header, row)
    assert [m.kind for m in detect(text)] == ["vkn"] * 50
    assert VKN not in mask_text(text)[0]

    findings = scan_text(text)
    assert [f.kind for f in findings] == ["vkn"] * 50
    assert all(VKN not in f.excerpt for f in findings)

    location = tmp_path / "firms.csv"
    location.write_bytes(text.replace("\n", "\r\n").encode("cp1254"))
    assert len(scan_file(location)) == 50


def test_other_columns_stay_quiet() -> None:
    text = table("vergi_no,siparis\n" + "-" * 60, ",1234567890 ve bir de uzunca bir aciklama {i}")
    text += table("", "1,1234567890")
    text += "x" * 60 + ",1234567890\n"
    assert detect(text) == []
    assert scan_text(text) == []


def test_a_sentence_is_not_a_heading() -> None:
    text = "Vergi no, adres ve telefon gerekir.\n" + "x" * 60 + "\nSipariş 1234567890, iki adet\n"
    assert detect(text) == []


def test_a_filter_does_not_print_the_tax_id_in_an_excerpt() -> None:
    text = table("vergi_no,mail", "1234567890,kisi{i}@example.com")
    findings = scan_text(text, kinds=["email"])
    assert len(findings) == 50
    assert all(VKN not in f.excerpt for f in findings)
