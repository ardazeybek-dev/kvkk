"""Detectors for Türkiye-specific personal data.

The design goal here is *not* to find as much as possible — it is to be quiet
enough that people actually leave the tool switched on. A scanner that cries
wolf on every eleven-digit number gets deleted from CI on day two.

Three rules keep the noise down:

1. **Checksums beat regular expressions.** TCKN, IBAN, VKN and card numbers all
   carry a check digit, so a random run of digits is rejected outright. Only
   values that survive the checksum are reported as :attr:`Confidence.HIGH`.
2. **Ambiguous shapes need context.** A bare ten-digit number is a valid tax ID
   once in every ten tries by pure chance, so ``vkn`` is only reported when a
   nearby word ("vkn", "vergi no", "tax") agrees with the reading.
3. **Everything else is graded, not dropped.** A phone number written ``+90 …``
   is stronger evidence than seven loose digits, and the report says so instead
   of pretending both are equally certain.
"""

from __future__ import annotations

import io
import re
from bisect import bisect_left
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass

from trkit import is_valid_iban, is_valid_tckn

from .models import Confidence, Match

__all__ = [
    "DETECTORS",
    "available_kinds",
    "detect",
    "is_valid_credit_card",
    "is_valid_vkn",
    "label_for",
]

# A digit may not sit directly next to the match: it stops a 16-digit card
# number from also being reported as an 11-digit national ID.
_L = r"(?<![0-9])"
_R = r"(?![0-9])"

# Text copied from web pages and spreadsheets often has non-breaking spaces.
_SEP = r"[ \u00a0.\-]?"
_GAP = r"[ \u00a0\-]{0,2}"
_GROUP = r"[ \u00a0\-]?"

_AREA = r"(?:5[0-9]{2}|2[1-9][0-9]|3[1-9][0-9]|4[1-9][0-9])"
_COUNTRY = r"(?:\(\+?90\)|(?:\+|00)?90)"

_CONTEXT_RADIUS = 48


# --------------------------------------------------------------------------- #
# checksum helpers
# --------------------------------------------------------------------------- #


def is_valid_vkn(value: str | int) -> bool:
    """Report whether a Turkish tax identification number is valid.

    A VKN is ten digits. For each of the first nine digits, ``(digit + 9 - i)``
    is reduced modulo 10, multiplied by ``2 ** (9 - i)``, reduced modulo 9 (with
    zero standing in for nine), and the sum of those terms determines the tenth
    digit.

    Note how weak this check is on its own: there is a single check digit, so
    roughly one in ten arbitrary ten-digit numbers passes. That is why the
    ``vkn`` detector also demands a supporting word nearby.

    >>> is_valid_vkn("4540536920")
    True
    >>> is_valid_vkn("4540536921")
    False
    >>> is_valid_vkn("1234567890")  # a checksum is not a meaning
    True
    """
    text = re.sub(r"\s+", "", str(value))
    if not re.fullmatch(r"[0-9]{10}", text):
        return False

    total = 0
    for index, char in enumerate(text[:9]):
        tmp = (int(char) + 9 - index) % 10
        if tmp == 0:
            continue
        product = (tmp * pow(2, 9 - index)) % 9
        total += 9 if product == 0 else product

    return (10 - total % 10) % 10 == int(text[9])


def is_valid_credit_card(value: str) -> bool:
    """Report whether a card number passes the Luhn check.

    >>> is_valid_credit_card("4111 1111 1111 1111")
    True
    >>> is_valid_credit_card("4111 1111 1111 1112")
    False
    """
    digits = [int(char) for char in str(value) if char.isdigit()]
    if not 13 <= len(digits) <= 19:
        return False

    total = 0
    parity = len(digits) % 2
    for index, digit in enumerate(digits):
        if index % 2 == parity:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    return total % 10 == 0


def _is_plausible_ipv4(value: str) -> bool:
    return all(part.isdigit() and int(part) <= 255 for part in value.split("."))


# --------------------------------------------------------------------------- #
# confidence graders
# --------------------------------------------------------------------------- #


def _phone_confidence(match: re.Match[str]) -> Confidence:
    """A country code, a leading zero or a bracketed area code makes it a phone."""
    text = match.group(0)
    if text.startswith(("+90", "0090", "(+90)")):
        return Confidence.HIGH
    if text.startswith(("0", "90", "(")):
        return Confidence.MEDIUM
    return Confidence.LOW


# --------------------------------------------------------------------------- #
# detector table
# --------------------------------------------------------------------------- #


@dataclass(frozen=True, slots=True)
class Detector:
    """One kind of personal data and everything needed to recognise it."""

    kind: str
    label: str
    pattern: re.Pattern[str]
    confidence: Confidence = Confidence.MEDIUM
    validator: Callable[[str], bool] | None = None
    grader: Callable[[re.Match[str]], Confidence] | None = None
    context: re.Pattern[str] | None = None

    def grade(self, match: re.Match[str]) -> Confidence:
        return self.grader(match) if self.grader else self.confidence


DETECTORS: dict[str, Detector] = {
    detector.kind: detector
    for detector in (
        Detector(
            kind="tckn",
            label="Turkish national ID (TCKN)",
            pattern=re.compile(rf"{_L}[1-9][0-9]{{10}}{_R}"),
            confidence=Confidence.HIGH,
            validator=is_valid_tckn,
        ),
        Detector(
            kind="iban",
            label="IBAN",
            pattern=re.compile(
                rf"\bTR{_GROUP}[0-9]{{2}}(?:{_GROUP}[0-9]{{4}}){{5}}{_GROUP}[0-9]{{2}}{_R}", re.I
            ),
            confidence=Confidence.HIGH,
            validator=lambda value: is_valid_iban(re.sub(r"[\s\-]", "", value)),
        ),
        Detector(
            kind="credit_card",
            label="Payment card number",
            pattern=re.compile(
                # Not the decimals of 0.4111111111111111. The first digits have to be a
                # card's: one in ten timestamps and barcodes passes the checksum.
                rf"{_L}(?<![0-9]\.)"
                rf"(?:3[47][0-9]{{2}}{_GROUP}[0-9]{{6}}{_GROUP}[0-9]{{5}}"  # Amex, 4-6-5
                # Diners, 4-6-4
                rf"|3(?:0[0-5]|[689][0-9])[0-9]{_GROUP}[0-9]{{6}}{_GROUP}[0-9]{{4}}"
                # Maestro and UnionPay go up to 19 digits.
                rf"|(?:5[0678]|6[0-9])[0-9]{{15,17}}"
                # Old Visa cards have 13 digits.
                rf"|4[0-9]{{3}}(?:{_GROUP}[0-9]{{4}}){{2}}{_GROUP}[0-9]"
                # Mastercard starts with 22-27 or 5, Troy with 9792.
                rf"|(?:(?:2[2-7]|[3-6][0-9])[0-9]{{2}}|9792)(?:{_GROUP}[0-9]{{4}}){{3}}){_R}"
            ),
            confidence=Confidence.HIGH,
            validator=is_valid_credit_card,
        ),
        Detector(
            kind="vkn",
            label="Tax ID (VKN)",
            pattern=re.compile(rf"{_L}[0-9]{{10}}{_R}"),
            confidence=Confidence.HIGH,
            validator=is_valid_vkn,
            # One in ten random ten-digit numbers passes the checksum, so the
            # surrounding text has to agree that this is a tax ID at all.
            # Column names join the words (vergi_no, tax_id), and invoices often name
            # only the tax office: "Kadıköy V.D. 1234567890".
            context=re.compile(
                r"vkn|v\.\s?k\.\s?n|vergi[\s_\-]*(?:kimlik|no|numara|daire)"
                r"|(?<!syn)tax[\s_\-]*(?:payer|id|no|num)"
                r"|(?-i:\bV\.\s?D\b|\bVD\b)",
                re.I,
            ),
        ),
        Detector(
            kind="phone",
            label="Phone number",
            pattern=re.compile(
                # Not the decimals of a number such as 0.5321234567. A comma after a
                # digit may also separate the columns of a CSV file, so it only counts
                # as a decimal comma before a bare landline or after a lone zero.
                rf"{_L}(?<![0-9]\.)"
                rf"(?:(?<![0-9],)|(?=[0+(]|90|[0-9]{{3}}[ \-])|(?<!^0,)(?<![^0-9]0,)(?=5))"
                rf"(?:{_COUNTRY}{_GAP})?"
                # The area code: 532, 0532, 0 532, (532), (0532) or 0 (532).
                rf"(?:(?:0{_GAP})?\(0?{_AREA}\)|(?:0{_GAP})?{_AREA})"
                rf"(?:{_GAP}|\.)[0-9]{{3}}{_SEP}[0-9]{{2}}{_SEP}[0-9]{{2}}{_R}"
            ),
            grader=_phone_confidence,
        ),
        Detector(
            kind="email",
            label="E-mail address",
            # The limit is the standard's, and it keeps long lines without an @ fast.
            pattern=re.compile(r"\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
            confidence=Confidence.MEDIUM,
        ),
        Detector(
            kind="plate",
            label="Licence plate",
            pattern=re.compile(
                r"(?<![0-9A-Za-zÇĞİÖŞÜçğıöşü])"
                r"(?:0[1-9]|[1-7][0-9]|8[01])[ ]?[A-ZÇĞİÖŞÜ]{1,3}[ ]?[0-9]{2,5}"
                rf"{_R}"
            ),
            confidence=Confidence.MEDIUM,
        ),
        Detector(
            kind="ip",
            label="IP address",
            pattern=re.compile(rf"{_L}(?:[0-9]{{1,3}}\.){{3}}[0-9]{{1,3}}{_R}"),
            # An IP address is personal data under KVKK, but it is just as
            # likely to be a service address, so a human decides.
            confidence=Confidence.LOW,
            validator=_is_plausible_ipv4,
        ),
    )
}

_CONFIDENCE_RANK = {Confidence.HIGH: 3, Confidence.MEDIUM: 2, Confidence.LOW: 1}


def available_kinds() -> list[str]:
    """Every detector name, in report order."""
    return list(DETECTORS)


def label_for(kind: str) -> str:
    """Human-readable name for a detector, falling back to the raw kind."""
    detector = DETECTORS.get(kind)
    return detector.label if detector else kind


def _has_context(text: str, match: re.Match[str], pattern: re.Pattern[str]) -> bool:
    start = max(0, match.start() - _CONTEXT_RADIUS)
    end = min(len(text), match.end() + _CONTEXT_RADIUS)
    return pattern.search(text[start:end]) is not None


@dataclass(frozen=True, slots=True)
class TableHeader:
    """The heading row of a CSV file: which columns hold tax IDs."""

    delimiter: str
    columns: frozenset[int]


# The heading is far from most rows, but nothing beyond this is worth counting.
_MAX_ROW_PREFIX = 20_000


def _column_at(prefix: str, delimiter: str) -> int:
    """How many cells end in ``prefix``. A delimiter inside quotes ends none."""
    return sum(part.count(delimiter) for part in prefix.split('"')[::2])


def table_header(line: str) -> TableHeader | None:
    """Read ``line`` as the heading row of a table, if it names a tax ID column."""
    pattern = DETECTORS["vkn"].context
    if pattern is None or not pattern.search(line) or re.search(r"[0-9]{4}", line):
        return None
    delimiter = max(";,\t|", key=line.count)
    if delimiter not in line:
        return None
    columns = {
        _column_at(line[: found.start()], delimiter)
        for found in re.finditer(rf"[^{re.escape(delimiter)}]+", line)
        if pattern.search(found.group(0))
    }
    return TableHeader(delimiter, frozenset(columns))


def first_row(lines: Iterable[str]) -> str:
    """The first line with something in it, past the ``sep=;`` line Excel writes."""
    for line in lines:
        if line.strip() and not line.lower().startswith("sep="):
            return line
    return ""


def _in_named_column(text: str, match: re.Match[str], header: TableHeader) -> bool:
    """Whether the match fills a whole cell under a tax ID heading."""
    earliest = max(0, match.start() - _MAX_ROW_PREFIX)
    newline = text.rfind("\n", earliest, match.start())
    if newline < 0 and earliest:
        return False
    line_start = newline + 1
    before = text[line_start : match.start()]
    after = text[match.end() : match.end() + 8].split("\n")[0].lstrip(' "\r')
    opened = before.rstrip(' "')
    if opened and not opened.endswith(header.delimiter):
        return False
    if after and not after.startswith(header.delimiter):
        return False
    return _column_at(before, header.delimiter) in header.columns


def _resolve_overlaps(matches: list[Match]) -> list[Match]:
    """Keep the strongest reading when two detectors claim the same characters.

    An IBAN written without spaces also contains runs of digits that look like
    other things; reporting both would double-count the same leak. Sorting by
    confidence and then by length means the most specific detector wins.
    """
    ordered = sorted(
        matches,
        key=lambda m: (-_CONFIDENCE_RANK[m.confidence], -m.length, m.start),
    )

    # What is kept never overlaps, so in position order only the last one that
    # starts before the candidate ends can touch it.
    kept: list[Match] = []
    starts: list[int] = []
    for candidate in ordered:
        at = bisect_left(starts, candidate.end)
        if at and kept[at - 1].end > candidate.start:
            continue
        starts.insert(at, candidate.start)
        kept.insert(at, candidate)

    return kept


def detect(
    text: str,
    kinds: Sequence[str] | None = None,
    min_confidence: Confidence = Confidence.LOW,
) -> list[Match]:
    """Find every piece of personal data in ``text``, ordered by position.

    ``kinds`` keeps only the named detectors' matches; ``min_confidence``
    drops weaker readings. Both narrow the finished result, so asking for less
    never turns up a reading the full scan rejects, such as a card number made
    of digits from the middle of an IBAN.

    >>> [m.kind for m in detect("TCKN: 10000000146")]
    ['tckn']
    >>> detect("sipariş no 12345678901")  # fails the checksum
    []
    """
    # Most rows of a CSV file are too far from the heading to see it nearby.
    header = table_header(first_row(io.StringIO(text))) if "\n" in text else None
    return detect_in_table(text, header, kinds, min_confidence)


def detect_in_table(
    text: str,
    header: TableHeader | None,
    kinds: Sequence[str] | None = None,
    min_confidence: Confidence = Confidence.LOW,
) -> list[Match]:
    """:func:`detect` for rows whose heading was read earlier."""
    selected = {detector.kind for detector in _select(kinds)}
    threshold = _CONFIDENCE_RANK[min_confidence]

    matches: list[Match] = []
    for detector in DETECTORS.values():
        for raw in detector.pattern.finditer(text):
            value = raw.group(0)

            if detector.validator and not detector.validator(value):
                continue
            if (
                detector.context
                and not _has_context(text, raw, detector.context)
                and not (header and _in_named_column(text, raw, header))
            ):
                continue

            matches.append(
                Match(
                    kind=detector.kind,
                    value=value,
                    start=raw.start(),
                    end=raw.end(),
                    confidence=detector.grade(raw),
                )
            )

    return [
        match
        for match in _resolve_overlaps(matches)
        if match.kind in selected and _CONFIDENCE_RANK[match.confidence] >= threshold
    ]


def _select(kinds: Iterable[str] | None) -> list[Detector]:
    if kinds is None:
        return list(DETECTORS.values())

    selected: list[Detector] = []
    for kind in kinds:
        try:
            selected.append(DETECTORS[kind])
        except KeyError:
            known = ", ".join(DETECTORS)
            raise ValueError(f"unknown detector {kind!r}; available: {known}") from None
    return selected
