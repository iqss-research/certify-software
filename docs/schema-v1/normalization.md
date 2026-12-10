STATUS: DRAFT-5 (2026-10-21: stargazer's and xtable's header lines in .txt
and .log files, and the integer object an inflated stream's indirect /Length
names; 2026-10-19: the creation time in an SVG
figure's metadata; 2026-10-18: compressed PDF streams, the PDF index, and
date comments in .tex and .html;
2026-10-09: the byte rules as this implementation computes them; the
paper fixes the categories, sm:norm).  Precedent: the per-format handlers
of strip-nondeterminism (reproducible-builds).
- PDF: /CreationDate, /ModDate, /Producer, /ID entries — zero-filled
  at fixed length (offsets preserved) — INCLUDING when the Info
  dictionary sits in a compressed object stream (PDF 1.5+) or the
  date lives in an XMP metadata packet: the handler must decompress,
  zero, and recompress deterministically, or zero the packet in place.
  Version 1 (2026-10-09): the four entries are zero-filled in uncompressed
  dictionaries, and the date and identifier values of an XMP packet
  (xmp:CreateDate, xmp:ModifyDate, xmp:MetadataDate, pdf:Producer,
  xmpMM:DocumentID, xmpMM:InstanceID) in place. 2026-10-18: a stream
  whose one filter is FlateDecode and whose inflated bytes carry one of
  those marks (an object stream holding the Info dictionary, as Cairo
  writes it; a compressed XMP packet) is written out inflated, with the
  marks zero-filled, in place of its compressed bytes; nothing is
  re-compressed, since no compressor is named. The file's index is then
  zero-filled, because the compressed length of such a stream may differ
  between two honest runs and move every later offset: the direct /Length
  of every stream, the integer object that an inflated stream's indirect
  `/Length n 0 R` names (`n 0 obj 275 endobj`, as Cairo writes the length
  of its object stream; zero-filled at its length; 2026-10-21, after two
  honest runs' compressed lengths differed by one byte), the offset and
  generation of every cross-reference table entry, the data
  of a cross-reference stream (dropped; its dictionary stays), startxref
  and /Prev. The index carries no content. A stream behind two filters,
  or one that does not inflate, is left as written.
- Stata .dta: the header timestamp every save writes — filled with the
  byte 0x00: formats 117 to 119, the 17 bytes after the <timestamp> tag's
  length byte; formats 113 to 115, the 18-byte field at offset 91. "Zero-
  filled" means the byte 0x00 in a binary header and the character "0" in
  a text field. Other formats are left as written.
- Zip-container office formats (.xlsx, .docx, .pptx): the normalized bytes
  are the container's entries laid out as one run, in the container's order,
  each as `name SP time SP length LF content`, where the time is the entry's
  time clamped to SOURCE_DATE_EPOCH (a later time becomes the epoch, an
  earlier one stays), spelled YYYY-MM-DDThh:mm:ss; the length is the
  content's length in bytes as decimal; and the content is the entry's
  uncompressed bytes, with the two dcterms dates of docProps/core.xml
  zero-filled at their length and every other byte as written. Nothing is
  re-compressed (two compression libraries give different bytes). A
  container that cannot be read whole, or whose entries would unpack beyond
  the unpack ceiling (constants.json unpack_ceiling_bytes, 200,000,000 bytes, a
  fixed value; until 8 December 2026 the same number as C_blob, which is now
  the archive's own), is left as written.
- Logs (.log): Stata's `opened on:` and `closed on:` stamp lines are
  dropped; R's `system.time()`/`proc.time()` pair of lines (`user system
  elapsed` and the numbers under it) and Stata's `timer list` rows are
  dropped. Other elapsed-time and memory lines wait for a pattern here.
- LaTeX tables (.tex): a comment-only line (optional blanks, then %)
  carrying a time of day (hh:mm or hh:mm:ss) or a date (an ISO date, or a
  month name with a day and a year) is dropped with its line ending:
  stargazer's `% Date and time: Fri, Oct 17, 2026 - 10:23:45 AM` and
  xtable's `% Sun Oct 18 19:35:22 2026`. A line with content before the %
  is left as written (2026-10-18).
- HTML tables (.html, .htm): a one-line comment `<!-- ... -->` carrying a
  time of day or a date is dropped (stargazer's HTML header; 2026-10-18).
- Text files and logs (.txt, .log): stargazer's `% Date and time: ...` line
  and xtable's `% <weekday> <month> <day> <hh:mm:ss> <year>` line, in exactly
  those forms, are dropped with their line endings: a LaTeX table printed
  into a text file (print.xtable(file = "x.txt"), stargazer(out = "x.txt"))
  or sent to a sink() log carries them. No other `%` line is touched, since
  in a text file a `%` is not a comment mark. For a .log file this comes
  after the log rule above. 2026-10-21 (two real
  packages were T2 on those lines alone), DRAFT.
- SVG figures (.svg): the content of a `<dc:date>` element is dropped and
  the element kept (matplotlib's SVG writer stamps the creation time in the
  figure's metadata, so two honest runs differed); every other byte as
  written. 2026-10-19, DRAFT.
- Document date stamps: SOURCE_DATE_EPOCH renders these fixed already
  in build tools; statistical software ignores it, so any residue is
  listed here explicitly.
- Uninitialized padding in .dta/.sav: zero the named byte ranges per
  format version.
Rule of the paper: every byte not named here is left exactly as
written.  Stripped-vs-zero-filled must be fixed per pattern.
