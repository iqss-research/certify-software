"""Normalization of outputs before comparison (paper 2.2 and Appendix C; normalization.md).

Normalization strips generation noise, marks that do not change scientific content, so two
honest runs are not called different for cosmetic reasons. The paper's rule: every byte not
named in the list is left exactly as written, and where a mark is zero-filled its length is
kept, so offsets are preserved.

What this module implements, and how, by format (the format is the file's extension,
matched as bytes and case-sensitively like every other extension rule of the schema):

- .pdf: the values of /CreationDate, /ModDate, /Producer and /ID in uncompressed PDF
  dictionaries are zero-filled in place, and so are the date and identifier values inside an
  XMP metadata packet (xmp:CreateDate, xmp:ModifyDate, xmp:MetadataDate, pdf:Producer,
  xmpMM:DocumentID, xmpMM:InstanceID). A FlateDecode stream whose inflated bytes carry one of
  those marks (an object stream holding the Info dictionary, as Cairo writes it; a compressed
  XMP packet) is replaced by its inflated bytes with the marks zero-filled: compressed bytes are
  the compressor's, inflated bytes are the content's, and nothing is re-compressed. Because the
  compressed length of such a stream may differ between two honest runs, the file's index is
  zero-filled too: the direct /Length of every stream, the integer object an inflated stream's
  indirect `/Length n 0 R` names (Cairo writes the length of its object stream that way, and two
  honest runs' compressed lengths differed by a byte; 2026-10-21), the
  offsets of a cross-reference table, the data of a cross-reference stream (dropped), startxref
  and /Prev. The index carries no content. The index is touched only when a stream was inflated: with every mark at fixed
  length in a plain dictionary nothing moves, and a file from before this rule keeps its
  normalized hash (2026-10-18; DRAFT).
- .dta: the header timestamp: 17 bytes after the <timestamp> tag's length byte in formats
  117-119; the 18-byte field at offset 91 in formats 113-115. Both are filled with NUL bytes
  (the byte Stata itself writes for "no timestamp" in the old formats); the text formats above
  use the character "0". Other formats are left as written.
- .xlsx, .docx, .pptx: the container's entries are laid out as one byte run, in the container's
  order, each as `name SP time SP length LF content`: the entry's time clamped to
  SOURCE_DATE_EPOCH (a later time becomes the epoch, an earlier one stays), dcterms:created and
  dcterms:modified in docProps/core.xml zero-filled at their length, every other byte of every
  entry's content as written. Nothing is re-compressed: the paper requires every implementation
  to compute the same normalized bytes, and compressed bytes differ from one compression library
  to another. A container that cannot be read whole, or whose entries would unpack beyond
  the unpack ceiling (constants.UNPACK_CEILING_BYTES, fixed: 8 December 2026), is left as written.
- .log: Stata's "opened on:" and "closed on:" stamp lines are dropped, and so are the two
  runtime-metric echoes normalization.md names: R's system.time()/proc.time() pair of lines
  ("user system elapsed" and the three numbers under it) and Stata's `timer list` rows
  ("1: 0.52 / 1 = 0.5200"). Free-text elapsed-time or memory lines are left as written until
  the schema names their patterns.
- .tex: a comment-only line (optional blanks, then %) carrying a time of day or a date is
  dropped with its line ending: stargazer's `% Date and time: Fri, Oct 17, 2026 - 10:23:45 AM`
  and xtable's `% Sun Oct 18 19:35:22 2026`. A comment carries no content for LaTeX.
- .txt, .log: those two header lines in exactly their forms (stargazer's `% Date and time: ...`
  and xtable's `% <weekday> <month> <day> <hh:mm:ss> <year>`), which a LaTeX table printed into
  a text file or a sink() log carries, are dropped with their line endings; no other `%` line is
  touched, since in a text file a `%` is not a comment mark (2026-10-21: Lopez 2020 and Lelkes
  2017 were T2 on those lines alone; DRAFT).
- .html, .htm: a one-line comment `<!-- ... -->` carrying a time of day or a date is dropped
  (stargazer's HTML header). Both rules 2026-10-18, DRAFT.
- .svg: the content of a `<dc:date>` element is dropped, the element kept (matplotlib's SVG
  writer stamps the creation time in the figure's metadata; 2026-10-19, DRAFT).

normalization.md is a STARTER: the byte rules it leaves open are written down here as DRAFT,
not guessed silently.
"""

from __future__ import annotations

import io
import re
import time
import zipfile
import zlib
from collections.abc import Callable

from .spellings import CURRENT, Spellings

from . import constants

# ---- the dispatch by extension ---------------------------------------------------------------------

def normalize(path: str, data: bytes, spellings: Spellings = CURRENT) -> bytes:
    """The normalized bytes of one output file, under the spellings in force for the certificate
    (rulebook.spellings; the author's program: the current ones). Bytes not named in the list are unchanged."""
    for extensions, handler in _HANDLERS:
        if path.endswith(extensions):
            return handler(data, spellings)
    return data


def _zero(length: int) -> bytes:
    return b"0" * length


# ---- PDF -----------------------------------------------------------------------------------

_PDF_LITERAL = re.compile(rb"/(CreationDate|ModDate|Producer)\s*\(")
_PDF_HEX = re.compile(rb"/(CreationDate|ModDate|Producer)\s*<([0-9A-Fa-f\s]*)>")
_PDF_ID = re.compile(rb"/ID\s*\[\s*<([0-9A-Fa-f]*)>\s*<([0-9A-Fa-f]*)>\s*\]")
_XMP_TAGS = (b"xmp:CreateDate", b"xmp:ModifyDate", b"xmp:MetadataDate", b"pdf:Producer",
             b"xmpMM:DocumentID", b"xmpMM:InstanceID")
_XMP_ELEMENTS = [re.compile(rb"<" + tag + rb"(?:\s[^>]*)?>([^<]*)</" + tag + rb">") for tag in _XMP_TAGS]
_XMP_ATTRIBUTES = [re.compile(tag + rb'="([^"]*)"') for tag in _XMP_TAGS]


_PDF_MARKS = (b"/CreationDate", b"/ModDate", b"/Producer", b"/ID") + _XMP_TAGS   # what a stream must carry to be inflated
_PDF_STREAM_START = re.compile(rb"stream\r?\n")
_PDF_FILTER = re.compile(rb"/Filter\s*(\[[^\]]*\]|/[A-Za-z0-9]+)")
_PDF_NAME = re.compile(rb"/([A-Za-z0-9]+)")
_PDF_DIRECT_LENGTH = re.compile(rb"/Length\s+(\d+)\b(?!\s+\d+\s+R)")          # `/Length 12 0 R`, an indirect length, is left as written here
_PDF_INDIRECT_LENGTH = re.compile(rb"/Length\s+(\d+)\s+(\d+)\s+R\b")             # ... and the integer object it names is zero-filled instead
_PDF_XREF_STREAM = re.compile(rb"/Type\s*/XRef\b")
_PDF_XREF_ENTRY = re.compile(rb"^\d{10} \d{5}(?= [nf])", re.MULTILINE)            # one line of a cross-reference table
_PDF_STARTXREF = re.compile(rb"(startxref\s*\r?\n)(\d+)")
_PDF_PREV = re.compile(rb"(/Prev\s+)(\d+)\b")


def normalize_pdf(data: bytes, spellings: Spellings = CURRENT) -> bytes:
    """The marks zero-filled in place; then every FlateDecode stream carrying a mark inflated and
    zero-filled; and, only when a stream was inflated, the file's index zero-filled too (the
    module's docstring): with the marks at fixed length in plain dictionaries nothing moves, and
    a file from before this rule keeps its normalized hash."""
    marked = _zero_pdf_marks(data)
    inflated, changed, indirect = _inflate_marked_streams(marked)
    if not changed:
        return inflated
    indexed = _zero_pdf_index(inflated)
    return _zero_indirect_lengths(indexed, indirect) if spellings.has("pdf-indirect-length") else indexed


def _zero_pdf_marks(data: bytes) -> bytes:
    out = bytearray(data)
    _zero_pdf_literal_strings(data, out)
    _zero_pdf_hex_strings(data, out)
    _zero_pdf_identifiers(data, out)
    _zero_xmp_values(data, out)
    return bytes(out)


def _inflate_marked_streams(data: bytes) -> tuple[bytes, bool, list[tuple[bytes, bytes]]]:
    """The file with every FlateDecode stream whose inflated bytes carry a mark written out
    inflated, the marks zero-filled and the dictionary's direct /Length zero-filled; whether any
    was; and the (number, generation) of every integer object an inflated stream's indirect
    /Length names. When a stream was inflated, each cross-reference stream is written without
    its data, its /Length and /Prev zero-filled. Every other stream, and one that does not
    inflate, is left as written."""
    streams = list(_streams(data))
    inflated = {i: _inflated_with_marks(dictionary, data[data_at:end]) for i, (dictionary_at, dictionary, data_at, end) in enumerate(streams)}
    if not any(inflated.values()):
        return data, False, []
    pieces: list[bytes] = []
    indirect: list[tuple[bytes, bytes]] = []
    at = 0
    for i, (dictionary_at, dictionary, data_at, end) in enumerate(streams):
        if inflated[i] is not None:
            replacement = (_zero_lengths(dictionary), inflated[i])
            indirect += [(m.group(1), m.group(2)) for m in _PDF_INDIRECT_LENGTH.finditer(dictionary)]
        elif _PDF_XREF_STREAM.search(dictionary):
            replacement = (_zero_digits(_PDF_PREV, _zero_lengths(dictionary)), b"")
        else:
            continue
        pieces += [data[at:dictionary_at], replacement[0], data[dictionary_at + len(dictionary):data_at], replacement[1]]
        at = end
    pieces.append(data[at:])
    return b"".join(pieces), True, indirect


def _zero_indirect_lengths(data: bytes, references: list[tuple[bytes, bytes]]) -> bytes:
    """The integer of each named object (`18 0 obj 275 endobj`) zero-filled at its length."""
    for number, generation in references:
        definition = re.compile(rb"((?<![0-9])" + number + rb"\s+" + generation + rb"\s+obj\s*)(\d+)(\s*endobj)")
        data = definition.sub(lambda m: m.group(1) + b"0" * len(m.group(2)) + m.group(3), data, count=1)
    return data


def _streams(data: bytes):
    """Each stream of the file: (where its dictionary starts, the dictionary, where its data starts, where its data ends)."""
    at = 0
    for start in _PDF_STREAM_START.finditer(data):
        if start.start() < at:
            continue
        dictionary_at = _dictionary_start(data, start.start())
        if dictionary_at is None:
            continue
        dictionary = data[dictionary_at:start.start()]
        end = _stream_data_end(data, dictionary, start.end())
        if end is None:
            continue
        yield dictionary_at, dictionary, start.end(), end
        at = end


def _inflated_with_marks(dictionary: bytes, raw: bytes) -> bytes | None:
    """The stream's inflated bytes with the marks zero-filled, when its one filter is FlateDecode,
    it inflates, and the inflated bytes carry a mark; None otherwise."""
    if not _flate_alone(dictionary):
        return None
    try:
        inflated = zlib.decompress(raw)
    except zlib.error:
        return None
    if not any(mark in inflated for mark in _PDF_MARKS):
        return None
    return _zero_pdf_marks(inflated)


def _flate_alone(dictionary: bytes) -> bool:
    """The stream's one filter is FlateDecode (an image behind two filters is not inflated)."""
    found = _PDF_FILTER.search(dictionary)
    return found is not None and _PDF_NAME.findall(found.group(1)) == [b"FlateDecode"]


def _dictionary_start(data: bytes, stream_at: int) -> int | None:
    """The index of the `<<` opening the dictionary that ends just before `stream`, nesting counted."""
    i = stream_at
    while i > 0 and data[i - 1:i].isspace():
        i -= 1
    if data[i - 2:i] != b">>":
        return None
    depth = 0
    while i >= 2:
        pair = data[i - 2:i]
        if pair == b">>":
            depth += 1
            i -= 2
        elif pair == b"<<":
            depth -= 1
            i -= 2
            if depth == 0:
                return i
        else:
            i -= 1
    return None


def _stream_data_end(data: bytes, dictionary: bytes, data_at: int) -> int | None:
    """Where the stream's data ends: by its direct /Length when `endstream` follows there, else by
    the next `endstream` keyword (less one line ending)."""
    length = _PDF_DIRECT_LENGTH.search(dictionary)
    if length is not None:
        end = data_at + int(length.group(1))
        if end <= len(data) and data[end:end + 12].lstrip().startswith(b"endstream"):
            return end
    keyword = data.find(b"endstream", data_at)
    if keyword < 0:
        return None
    end = keyword
    if data[end - 2:end] == b"\r\n":
        return end - 2
    return end - 1 if data[end - 1:end] in (b"\n", b"\r") else end


def _zero_lengths(dictionary: bytes) -> bytes:
    return _PDF_DIRECT_LENGTH.sub(lambda m: m.group(0)[:-len(m.group(1))] + _zero(len(m.group(1))), dictionary)


def _zero_digits(pattern: re.Pattern[bytes], data: bytes) -> bytes:
    return pattern.sub(lambda m: m.group(1) + _zero(len(m.group(2))), data)


def _zero_pdf_index(data: bytes) -> bytes:
    """The cross-reference table's offsets and generations, startxref and /Prev, zero-filled at length."""
    data = _PDF_XREF_ENTRY.sub(lambda m: b"0000000000 00000", data)
    return _zero_digits(_PDF_PREV, _zero_digits(_PDF_STARTXREF, data))


def _literal_end(data: bytes, start: int) -> int:
    """Index just past the closing parenthesis of a PDF literal string starting at `start`
    (the index of the opening parenthesis). Handles backslash escapes and nested parentheses."""
    depth = 0
    i = start
    while i < len(data):
        ch = data[i:i + 1]
        if ch == b"\\":
            i += 2
            continue
        if ch == b"(":
            depth += 1
        elif ch == b")":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return -1


def _zero_pdf_literal_strings(data: bytes, out: bytearray) -> None:
    """/CreationDate (D:2026...) -> /CreationDate (0000...), the parentheses kept."""
    for match in _PDF_LITERAL.finditer(data):
        open_at = match.end() - 1
        close_at = _literal_end(data, open_at)
        if close_at >= 0:
            out[open_at + 1:close_at - 1] = _zero(close_at - 1 - (open_at + 1))


def _zero_pdf_hex_strings(data: bytes, out: bytearray) -> None:
    """/ModDate <44...> -> /ModDate <00...>, whitespace inside the brackets kept."""
    for match in _PDF_HEX.finditer(data):
        s, e = match.span(2)
        out[s:e] = bytes(c if chr(c).isspace() else ord("0") for c in data[s:e])


def _zero_pdf_identifiers(data: bytes, out: bytearray) -> None:
    """/ID [<...> <...>]: both identifiers zero-filled."""
    for match in _PDF_ID.finditer(data):
        for group in (1, 2):
            s, e = match.span(group)
            out[s:e] = _zero(e - s)


def _zero_xmp_values(data: bytes, out: bytearray) -> None:
    """<xmp:CreateDate>...</xmp:CreateDate> and the xmp:CreateDate="..." attribute form."""
    for pattern in _XMP_ELEMENTS + _XMP_ATTRIBUTES:
        for match in pattern.finditer(data):
            s, e = match.span(1)
            out[s:e] = _zero(e - s)


# ---- Stata .dta ------------------------------------------------------------------------------

_DTA_XML_MAGIC = b"<stata_dta>"
_DTA_TIMESTAMP_TAG = b"<timestamp>"
_DTA_OLD_FORMATS = (113, 114, 115)
_DTA_OLD_TIMESTAMP_AT = 91
_DTA_OLD_TIMESTAMP_LENGTH = 18


def normalize_dta(data: bytes, spellings: Spellings = CURRENT) -> bytes:
    if data.startswith(_DTA_XML_MAGIC):
        return _zero_dta_xml_timestamp(data)
    if len(data) > _DTA_OLD_TIMESTAMP_AT + _DTA_OLD_TIMESTAMP_LENGTH and data[0] in _DTA_OLD_FORMATS:
        out = bytearray(data)
        out[_DTA_OLD_TIMESTAMP_AT:_DTA_OLD_TIMESTAMP_AT + _DTA_OLD_TIMESTAMP_LENGTH] = b"\x00" * _DTA_OLD_TIMESTAMP_LENGTH
        return bytes(out)
    return data


def _zero_dta_xml_timestamp(data: bytes) -> bytes:
    """Formats 117-119: <timestamp> is followed by one length byte (17 or 0) and the stamp."""
    tag = data.find(_DTA_TIMESTAMP_TAG)
    if tag < 0:
        return data
    length_at = tag + len(_DTA_TIMESTAMP_TAG)
    if length_at >= len(data) or data[length_at] != 17 or length_at + 1 + 17 > len(data):
        return data
    out = bytearray(data)
    out[length_at + 1:length_at + 1 + 17] = b"\x00" * 17
    return bytes(out)


# ---- Zip-container office formats -----------------------------------------------------------

_CORE_DATES = re.compile(rb"(<dcterms:(created|modified)\b[^>]*>)([^<]*)(</dcterms:(created|modified)>)")
_CORE_PROPERTIES = "docProps/core.xml"


def _epoch_tuple() -> tuple[int, int, int, int, int, int]:
    t = time.gmtime(constants.SOURCE_DATE_EPOCH)
    return (t.tm_year, t.tm_mon, t.tm_mday, t.tm_hour, t.tm_min, t.tm_sec)


class _Unreadable(Exception):
    """A container this module leaves as written: damaged, of a kind zipfile cannot read, or one
    that would unpack beyond the unpack ceiling."""


# Everything zipfile raises for a damaged or unsupported container, beside its own BadZipFile.
_ZIP_FAILURES = (zipfile.BadZipFile, zlib.error, NotImplementedError, RuntimeError, EOFError, ValueError, _Unreadable)


def normalize_zip_office(data: bytes, spellings: Spellings = CURRENT) -> bytes:
    """The container's entries as one byte run with clamped times and zero-filled core dates, or
    its bytes as written when it cannot be read whole within the ceiling (so a crafted file can
    neither exhaust memory nor stop the check). Nothing is re-compressed, so every machine gives
    the same bytes."""
    try:
        return _entry_run(data)
    except _ZIP_FAILURES:
        return data


def _entry_run(data: bytes) -> bytes:
    epoch = _epoch_tuple()
    out = bytearray()
    with zipfile.ZipFile(io.BytesIO(data)) as source:
        entries = source.infolist()
        # zipfile never unpacks an entry beyond its stated size, so the stated sizes bound memory.
        if sum(info.file_size for info in entries) > constants.UNPACK_CEILING_BYTES:
            raise _Unreadable("the entries would unpack beyond the unpack ceiling")
        for info in entries:
            content = source.read(info)
            if info.filename == _CORE_PROPERTIES:
                content = _CORE_DATES.sub(lambda m: m.group(1) + _zero(len(m.group(3))) + m.group(4), content)
            out += _entry_header(info.filename, min(info.date_time, epoch), len(content)) + content
    return bytes(out)


def _entry_header(name: str, when: tuple[int, int, int, int, int, int], length: int) -> bytes:
    """`name SP time SP length LF`; the run is hashed, never parsed, so a space in a name is harmless."""
    return f"{name} {when[0]:04d}-{when[1]:02d}-{when[2]:02d}T{when[3]:02d}:{when[4]:02d}:{when[5]:02d} {length}\n".encode("utf-8")


# ---- Logs ------------------------------------------------------------------------------------

_STATA_STAMP = re.compile(rb"^\s*(opened on|closed on):.*(\r?\n|$)", re.MULTILINE)
# `timer list`: "   1:      0.52 /        1 =       0.5200"
_STATA_TIMER_ROW = re.compile(rb"^[ \t]*[0-9]+:[ \t]+[0-9.]+[ \t]*/[ \t]+[0-9]+[ \t]*=[ \t]+[0-9.]+[ \t]*(\r?\n|$)", re.MULTILINE)
# system.time() and proc.time(): the header line and the line of three numbers under it
_R_TIMING_PAIR = re.compile(rb"^[ \t]*user[ \t]+system[ \t]+elapsed[ \t]*\r?\n[ \t]*[0-9.]+[ \t]+[0-9.]+[ \t]+[0-9.]+[ \t]*(\r?\n|$)", re.MULTILINE)
_LOG_DROPPED = (_STATA_STAMP, _STATA_TIMER_ROW, _R_TIMING_PAIR)


def normalize_log(data: bytes, spellings: Spellings = CURRENT) -> bytes:
    for pattern in _LOG_DROPPED:
        data = pattern.sub(b"", data)
    return data


# ---- Documents with date comments -----------------------------------------------------------

_MONTHS = rb"(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*\.?"
_DATE_OR_TIME = re.compile(rb"\b\d{1,2}:\d{2}(?::\d{2})?\b"                          # a time of day: 10:23 or 10:23:45
                           rb"|\b\d{4}-\d{2}-\d{2}\b"                                 # an ISO date
                           rb"|\b" + _MONTHS + rb"\s+\d{1,2},?\s+\d{4}\b"              # Oct 17, 2026
                           rb"|\b\d{1,2}\s+" + _MONTHS + rb"\s+\d{4}\b")              # 17 Oct 2026
_TEX_COMMENT_LINE = re.compile(rb"^[ \t]*%[^\r\n]*(?:\r?\n|$)", re.MULTILINE)
_WEEKDAYS = rb"(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)"
_TABLE_HEADER_LINE = re.compile(rb"^[ \t]*%[ \t]*(?:Date and time:[^\r\n]*"                                  # stargazer's header
                                rb"|" + _WEEKDAYS + rb" " + _MONTHS + rb"\s+\d{1,2} \d{2}:\d{2}:\d{2} \d{4}[ \t]*)"   # xtable's: R's date()
                                rb"(?:\r?\n|$)", re.MULTILINE)
_HTML_COMMENT = re.compile(rb"<!--[^\r\n]*?-->")
_SVG_DATE = re.compile(rb"<dc:date>[^<]*</dc:date>")


def normalize_tex(data: bytes, spellings: Spellings = CURRENT) -> bytes:
    """A comment-only line carrying a time of day or a date is dropped with its line ending
    (stargazer's and xtable's headers); every other byte is left as written."""
    return _TEX_COMMENT_LINE.sub(lambda m: b"" if _DATE_OR_TIME.search(m.group(0)) else m.group(0), data)


def normalize_table_text(data: bytes, spellings: Spellings = CURRENT) -> bytes:
    """stargazer's and xtable's header lines, in exactly their forms, dropped from a text file or
    a log that a LaTeX table was printed into; every other byte, `%` lines included, as written.
    Under the spellings before 21 October 2026 the file is left as written."""
    return _TABLE_HEADER_LINE.sub(b"", data) if spellings.has("table-header-lines") else data


def normalize_log_file(data: bytes, spellings: Spellings = CURRENT) -> bytes:
    """A .log file: Stata's stamps and the timing echoes (normalize_log), then the table headers."""
    return normalize_table_text(normalize_log(data, spellings), spellings)


def normalize_html(data: bytes, spellings: Spellings = CURRENT) -> bytes:
    """A one-line comment carrying a time of day or a date is dropped (stargazer's HTML header)."""
    return _HTML_COMMENT.sub(lambda m: b"" if _DATE_OR_TIME.search(m.group(0)) else m.group(0), data)


def normalize_svg(data: bytes, spellings: Spellings = CURRENT) -> bytes:
    """The creation time matplotlib writes into a figure's metadata (`<dc:date>`) is dropped; the element stays."""
    return _SVG_DATE.sub(b"<dc:date></dc:date>", data)


_HANDLERS: tuple[tuple[tuple[str, ...], Callable[[bytes, Spellings], bytes]], ...] = (
    ((".pdf",), normalize_pdf),
    ((".dta",), normalize_dta),
    ((".xlsx", ".docx", ".pptx"), normalize_zip_office),
    ((".log",), normalize_log_file),
    ((".txt",), normalize_table_text),
    ((".tex",), normalize_tex),
    ((".html", ".htm"), normalize_html),
    ((".svg",), normalize_svg),
)
