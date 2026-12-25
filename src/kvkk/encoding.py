"""Work out how a file is encoded, so it can be read and written back unchanged.

Turkish logs and exports are not all UTF-8. Excel and older Windows programs
write cp1254, and ``>`` in Windows PowerShell writes UTF-16. Reading those as
UTF-8 turns ``Müşteri`` into ``M??teri``, and masking the file in place would
then make that damage permanent.
"""

from __future__ import annotations

import codecs
from collections.abc import Iterable
from pathlib import Path

_CHUNK_BYTES = 1 << 20
_PROBE_BYTES = 8192

#: Bytes that mean nothing in cp1254. A file that has one is something else.
_NOT_CP1254 = frozenset(b"\x81\x8d\x8e\x8f\x90\x9d\x9e")

#: Keeps bytes that do not fit the encoding, so that writing restores them.
LOSSLESS = "surrogateescape"


class BinaryFileError(ValueError):
    """The content is not text: an image, a PDF, an Excel file, an archive."""


def encoding_of(chunks: Iterable[bytes]) -> str:
    """Name the encoding of some text given as byte chunks.

    >>> encoding_of(["Müşteri".encode()])
    'utf-8'
    >>> encoding_of(["Müşteri".encode("cp1254")])
    'cp1254'
    >>> encoding_of([b"%PDF-1.7"])
    Traceback (most recent call last):
    ...
    kvkk.encoding.BinaryFileError: not a text file
    """
    decoder = codecs.getincrementaldecoder("utf-8")(LOSSLESS)
    first = True
    letters = strays = 0
    fits_cp1254 = True

    for chunk in chunks:
        if first and chunk:
            first = False
            if chunk.startswith(codecs.BOM_UTF16_LE):
                return "utf-16-le"
            if chunk.startswith(codecs.BOM_UTF16_BE):
                return "utf-16-be"
            if chunk.startswith(b"%PDF-") or b"\x00" in chunk[:_PROBE_BYTES]:
                raise BinaryFileError("not a text file")
        if chunk.isascii():
            # A pending partial character is completed or rejected here.
            text = decoder.decode(chunk[:4])
            decoder.reset()
        else:
            text = decoder.decode(chunk)
            fits_cp1254 = fits_cp1254 and _NOT_CP1254.isdisjoint(chunk)
        if not text.isascii():
            strange = sum(1 for char in text if "\udc80" <= char <= "\udcff")
            strays += strange
            letters += sum(1 for char in text if char > "\x7f") - strange

    strays += len(decoder.getstate()[0])

    # One damaged byte in a UTF-8 log does not make it a cp1254 log.
    if strays > letters and fits_cp1254:
        return "cp1254"
    return "utf-8"


def file_encoding(path: Path) -> str:
    """The encoding of a file, read in chunks. Raises BinaryFileError or OSError."""
    with path.open("rb") as handle:
        return encoding_of(iter(lambda: handle.read(_CHUNK_BYTES), b""))


def decode(data: bytes) -> tuple[str, str]:
    """Bytes to text and the encoding's name. A byte order mark stays in the text."""
    name = encoding_of([data])
    return data.decode(name, LOSSLESS if name == "utf-8" else "surrogatepass"), name


def encode(text: str, name: str) -> bytes:
    """The reverse of :func:`decode`."""
    if name == "cp1254":
        return text.encode(name, "replace")
    return text.encode(name, LOSSLESS if name == "utf-8" else "surrogatepass")
