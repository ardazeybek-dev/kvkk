"""Files that are not UTF-8, and files that are not text."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from typer.testing import CliRunner

from kvkk.cli import app
from kvkk.encoding import BinaryFileError, decode, encode, encoding_of
from kvkk.scan import scan_file, scan_path

runner = CliRunner()

TCKN = "10000000146"
MASKED = "100******46"
TEXT = f"Müşteri: {TCKN}\r\nAdı: İpek Ağaoğlu\r\n"

ENCODINGS = {
    "utf-8": TEXT.encode(),
    "utf-8 with BOM": TEXT.encode("utf-8-sig"),
    "cp1254": TEXT.encode("cp1254"),
    "utf-16": b"\xff\xfe" + TEXT.encode("utf-16-le"),
    "utf-16 big endian": b"\xfe\xff" + TEXT.encode("utf-16-be"),
}


def masked_bytes(data: bytes) -> bytes:
    """The input with only the national ID changed."""
    codec = "utf-16-be" if data[:2] == b"\xfe\xff" else "utf-16-le"
    if data[:2] not in (b"\xfe\xff", b"\xff\xfe"):
        codec = "ascii"
    return data.replace(TCKN.encode(codec), MASKED.encode(codec))


@pytest.mark.parametrize("data", ENCODINGS.values(), ids=ENCODINGS)
def test_scan_reads_every_text_encoding(tmp_path: Path, data: bytes) -> None:
    target = tmp_path / "export.csv"
    target.write_bytes(data)
    (finding,) = scan_file(target)
    assert (finding.kind, finding.line, finding.column) == ("tckn", 1, 10)
    assert "Müşteri" in finding.excerpt


@pytest.mark.parametrize("data", ENCODINGS.values(), ids=ENCODINGS)
def test_mask_changes_nothing_but_the_value(tmp_path: Path, data: bytes) -> None:
    target = tmp_path / "export.csv"
    target.write_bytes(data)
    copy = tmp_path / "copy.csv"

    assert runner.invoke(app, ["mask", str(target), "-o", str(copy)]).exit_code == 0
    assert copy.read_bytes() == masked_bytes(data)

    assert runner.invoke(app, ["mask", str(target), "--in-place"]).exit_code == 0
    assert target.read_bytes() == masked_bytes(data)


@pytest.mark.parametrize("data", ENCODINGS.values(), ids=ENCODINGS)
def test_mask_works_as_a_pipe_without_utf8_mode(data: bytes) -> None:
    """A real process, with the Windows default of cp1254 for redirected output."""
    result = subprocess.run(
        [sys.executable, "-m", "kvkk.cli", "mask"],
        input=data,
        capture_output=True,
        env={**os.environ, "PYTHONUTF8": "0", "PYTHONIOENCODING": "cp1254"},
    )
    assert result.returncode == 0, result.stderr.decode(errors="replace")
    assert result.stdout == masked_bytes(data)


def test_one_damaged_byte_does_not_change_the_encoding() -> None:
    data = "müşteri ağ ".encode() * 3 + b"\xff\n" + TCKN.encode()
    text, name = decode(data)
    assert name == "utf-8"
    assert encode(text, name) == data


def test_a_character_split_between_chunks_is_still_utf8() -> None:
    data = "aş".encode()
    assert encoding_of([data[:2], data[2:]]) == "utf-8"
    assert encoding_of([b"a\xfe", b"bc"]) == "cp1254"
    assert encoding_of([b"abc\xfe"]) == "cp1254"


@pytest.mark.parametrize("data", [b"PK\x03\x04\x14\x00\x06", b"%PDF-1.7\n1 0 obj\n"])
def test_binary_files_are_never_called_clean_or_rewritten(tmp_path: Path, data: bytes) -> None:
    target = tmp_path / "liste.xlsx"
    target.write_bytes(data)

    result = scan_path(tmp_path)
    assert (result.files_scanned, result.files_binary, result.bytes_scanned) == (0, 1, 0)

    scan = runner.invoke(app, ["scan", str(tmp_path), "--no-color"])
    assert "Clean" not in scan.output
    assert "Nothing was scanned" in scan.output
    assert "1 binary file not read" in scan.output

    report = runner.invoke(app, ["scan", str(tmp_path), "--json"])
    assert json.loads(report.stdout)["summary"]["files_binary"] == 1

    mask = runner.invoke(app, ["mask", str(target), "--in-place"])
    assert mask.exit_code == 2
    assert target.read_bytes() == data

    with pytest.raises(BinaryFileError):
        decode(data)


def test_a_clean_scan_still_mentions_the_binary_files(tmp_path: Path) -> None:
    (tmp_path / "a.txt").write_text("merhaba", encoding="utf-8")
    (tmp_path / "b.png").write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00")
    page = tmp_path / "report.html"
    result = runner.invoke(app, ["scan", str(tmp_path), "--no-color", "--html", str(page)])
    assert "no personal data found in 1 file." in result.output
    assert "1 binary file not read" in result.output
    assert "1 binary file not read" in page.read_text(encoding="utf-8")


@pytest.mark.skipif(os.name == "nt", reason="Windows has no permission bits")
def test_in_place_keeps_the_permissions(tmp_path: Path) -> None:
    target = tmp_path / "app.log"
    target.write_text(TCKN, encoding="utf-8")
    target.chmod(0o640)
    runner.invoke(app, ["mask", str(target), "--in-place"])
    assert target.stat().st_mode & 0o777 == 0o640
