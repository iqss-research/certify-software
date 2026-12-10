# pack() header spelling — re-synced 2026-09-01 to the paper (sm:close)
Files in path-sorted order (bytewise, after NFC).  Per file one
header line "path SP length SP mode" (single spaces), then a newline,
then the raw bytes; the path is written as its UTF-8 bytes (NFC), and
every other byte of the header is ASCII (2026-09-06: a path such as
cafe-with-accent.csv cannot be encoded as ASCII).  length: decimal, no leading zeros.  mode: the
constant 644 for every file (pack_mode in constants.json) — never read
from the disk, so pack() is a pure function of paths and bytes.  No
owner, group, or mtime.  Paths may contain spaces, so a header line is
parsed from the RIGHT: last field mode, second-last length, the rest
path.  Directories are not carried (empty directories are rejected at
preflight); paths differing only in letter case are rejected at
preflight.
