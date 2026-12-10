"""What differs by language: the extensions, the interpreter and its launch flags, the loading
line and where it goes, and the capture file it loads (schema-v1 capture/loading-line.md;
constants.json R_launch_flags and user_startup_skip_flags; paper Appendix C).

R, Python and Stata run. Stata's batch mode (`-b do`, `/e do` on Windows) writes a log where it starts and exits
with status 0 whatever happened; rulebook.stata starts it outside the tree and reads that log (2026-11-06).
"""

from __future__ import annotations

import glob
import os
import re
import shutil
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass

from . import constants
from .classify import is_code

_CODING_COOKIE = re.compile(r"^[ \t\f]*#.*?coding[:=]")
_FUTURE_IMPORT = re.compile(r"^from\s+__future__\s+import\b")
_DOCSTRING_OPEN = re.compile(r"^\s*[rRuUbB]{0,2}(" + '"""' + "|'''" + ")")


# ---- where the loading line goes: one rule per language (loading-line.md) ------------------------------

def _first_line(lines: list[str]) -> int:
    """Stata: line 1."""
    return 0


def _after_shebang(lines: list[str]) -> int:
    """R: line 1, or after a shebang."""
    return 1 if lines and lines[0].startswith("#!") else 0


def _after_python_preamble(lines: list[str]) -> int:
    """Python: after a shebang, an encoding cookie, the module docstring and the `from __future__` imports."""
    i = 0
    if i < len(lines) and lines[i].startswith("#!"):
        i += 1
    if i < len(lines) and _CODING_COOKIE.match(lines[i]):
        i += 1
    return _after_future_imports(lines, _after_docstring(lines, i))


def _after_docstring(lines: list[str], start: int) -> int:
    """The index after a module docstring that begins at `start` (blank lines before it skipped), else `start`."""
    i = start
    while i < len(lines) and lines[i].strip() == "":
        i += 1
    if i >= len(lines):
        return start
    match = _DOCSTRING_OPEN.match(lines[i])
    if match is None:
        return start
    quote = match.group(1)
    rest = lines[i][match.end():]
    if quote in rest:
        return i + 1
    for j in range(i + 1, len(lines)):
        if quote in lines[j]:
            return j + 1
    return start


def _after_future_imports(lines: list[str], start: int) -> int:
    """The index after the last `from __future__` import, looking past blank lines and comments only."""
    after_futures = start
    j = start
    while j < len(lines) and (lines[j].strip() == "" or lines[j].lstrip().startswith("#") or _FUTURE_IMPORT.match(lines[j])):
        if _FUTURE_IMPORT.match(lines[j]):
            after_futures = j + 1
        j += 1
    return after_futures


# ---- the languages ---------------------------------------------------------------------------------------

@dataclass(frozen=True)
class Language:
    name: str                          # the name the audit, the step record and the capsule use
    extensions: tuple[str, ...]
    interpreter: str                   # the command looked up on PATH when the author names none
    flags: tuple[str, ...]             # launch flags that skip the machine's startup files and saved state
    loading_line: str
    capture_file: str                  # the added file the loading line loads (an "added" file of group c)
    runnable: bool
    insertion: Callable[[list[str]], int]      # the first line index the language permits for the loading line

    def insertion_index(self, lines: list[str]) -> int:
        """The line index the loading line goes at, for a file split into lines without their endings."""
        return self.insertion(lines)


def _extensions_of(name: str) -> tuple[str, ...]:
    """The language's extensions, from the rule book's one table."""
    return tuple(extension for extension, language in constants.LANGUAGE_BY_EXTENSION.items() if language == name)


# R is launched without --no-init-file: that flag makes R blank R_PROFILE_USER in its own environment,
# so the processes it launches would lose the run's startup hook (loading-line.md duty 8). The
# machine's profile is skipped all the same, because R_PROFILE_USER names the run's hook instead.
R = Language("R", _extensions_of("R"), "Rscript", ("--no-save", "--no-restore", "--no-environ"),
             constants.LOADING_LINES["R"], "certified_capture.R", runnable=True, insertion=_after_shebang)
def python_command(windows: bool = os.name == "nt") -> str:
    """The Python command looked up on PATH when the author names none: `python3` on a Mac and Linux;
    `python` on Windows, where `python3` is usually a store shortcut and not an interpreter (2026-10-19)."""
    return "python" if windows else "python3"


PYTHON = Language("python", _extensions_of("python"), python_command(), ("-s",), constants.LOADING_LINES["python"], "certified_capture.py", runnable=True,
                  insertion=_after_python_preamble)
STATA_COMMAND_NAMES = ("stata-mp", "stata-se", "stata-be", "stata")
STATA_APP_PATTERNS = tuple(f"/Applications/Stata*/Stata*.app/Contents/MacOS/{name}" for name in STATA_COMMAND_NAMES)   # a Mac keeps the command-line form inside the application bundle
STATA_WINDOWS_PATTERNS = tuple(rf"C:\Program Files\Stata*\{name}" for name in ("StataMP-64.exe", "StataSE-64.exe", "StataBE-64.exe", "Stata-64.exe"))


def stata_command(windows: bool = os.name == "nt") -> str:
    """The Stata command when the author names none (`--interpreter stata=<path>`): one on PATH, else the
    newest installation's command-line form on a Mac or on Windows, else `stata`."""
    for name in STATA_COMMAND_NAMES:
        if shutil.which(name):
            return name
    for pattern in (STATA_WINDOWS_PATTERNS if windows else STATA_APP_PATTERNS):
        found = sorted(glob.glob(pattern))
        if found:
            return found[-1]
    return "stata"


def stata_flags(windows: bool = os.name == "nt") -> tuple[str, ...]:
    """Batch mode, quiet: no window, no licence banner in the log (it names the licence holder), the log written
    where Stata starts, exit status 0 whatever happened (`/q /e` on Windows)."""
    return ("/q", "/e", "do") if windows else ("-q", "-b", "do")


STATA = Language("stata", _extensions_of("stata"), stata_command(), stata_flags(), constants.LOADING_LINES["stata"], "certified_capture.do", runnable=True,
                 insertion=_first_line)
LANGUAGES = (R, PYTHON, STATA)


def language_of(path: str) -> Language | None:
    for language in LANGUAGES:
        if path.endswith(language.extensions):
            return language
    return None


def languages_in(paths: Iterable[str]) -> list[Language]:
    """The languages of the code files outside the vendored library root, in a fixed order."""
    found = {language_of(p) for p in paths if is_code(p) and not p.startswith(constants.LIBRARY_ROOT)}
    return [language for language in LANGUAGES if language in found]


def interpreter_for(language: Language, interpreters: Mapping[str, str]) -> str:
    return interpreters.get(language.name, language.interpreter)


def with_loading_line(language: Language, data: bytes) -> bytes:
    """The target with the loading line inserted; the author's bytes are otherwise untouched."""
    text = data.decode("utf-8", errors="surrogateescape")
    lines = text.splitlines(keepends=True)
    index = language.insertion_index([line.rstrip("\r\n") for line in lines])
    if index > 0 and not lines[index - 1].endswith(("\n", "\r\n")):
        lines[index - 1] += "\n"
    lines.insert(index, language.loading_line + "\n")
    return "".join(lines).encode("utf-8", errors="surrogateescape")


UTF8_BOM = b"\xef\xbb\xbf"


def without_bom(data: bytes) -> bytes:
    """A script's bytes without a leading UTF-8 byte-order mark. The loading line goes first in a
    closed target, and a mark that is then no longer at the start stops Python with a syntax error
    (2026-10-19); the author's own copy keeps its mark, the closed copy's record
    hashes the script without it."""
    return data[len(UTF8_BOM):] if data.startswith(UTF8_BOM) else data
