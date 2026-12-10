"""Lines of the author's code that cannot work under certification, named before anything runs
(2026-10-19): a package installed while the script runs, where the runs have no
network and install nothing (the library is vendored instead, the instructions' Step 2b); and a
call that needs a person at the keyboard or a desktop program (RStudio, a data viewer, a file
dialog, a prompt), where the runs are plain Rscript and python3 with their input closed. Advice,
never a refusal: the closure runs decide. Only the author's code is read, a line that is only a
comment does not count, and the vendored library root and the capture code are exempt, as they
are from the audit."""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass

from . import constants
from .audit import as_text, is_capture_code, language_of, without_comment_lines

INSTALLS = "installs"
INTERACTIVE = "interactive"
PERMANENT = "permanent"

# a package installed at run time, by language
INSTALL_PATTERNS = {
    "R": re.compile(r"\b(?:install\.packages|install_github|install_gitlab|install_bitbucket|install_version|install_cran|install_local"
                    r"|renv::(?:restore|install|activate|hydrate)|pak::(?:pak|pkg_install)|pkg_install|BiocManager::install|p_install|p_load_gh)\s*\("),
    "python": re.compile(r"\b(?:pip3?|conda|mamba|uv)\b[\"']?\s*,?\s*[\"']?install\b|\bensurepip\b"),      # `pip install` as one string or as two words of a list
}
# a call that needs a person at the keyboard or a desktop program, by language
INTERACTIVE_PATTERNS = {
    "R": re.compile(r"\brstudioapi::|\blibrary\(\s*[\"']?rstudioapi\b"
                    r"|(?<![\w.])(?:View|file\.choose|choose\.files|choose\.dir|readline|menu|askYesNo|select\.list|winDialog)\s*\("),
    "python": re.compile(r"(?<![\w.])(?:input|getpass|breakpoint)\s*\(|\bgetpass\.getpass\s*\(|\bpdb\.set_trace\s*\(|\bwebbrowser\.open\w*\s*\("),
}
# a Stata setting written into the user's preferences, which outlives the run (`, permanently`, abbreviated to `perm` at least; 2026-11-09)
PERMANENT_PATTERNS = {
    "stata": re.compile(r"\b(?:set|mata\s+set|mata:\s*mata\s+set)\s[^\n]*,[^\n]*\bperm(?:a|an|ane|anen|anent|anentl|anently)?\b", re.IGNORECASE),
}
SHOWN_CALL = 40          # how much of the matched call the sentence quotes


@dataclass(frozen=True)
class Advisory:
    script: str
    line: int            # 1-based
    kind: str            # INSTALLS, INTERACTIVE or PERMANENT
    call: str            # the text matched, as written

    @property
    def sentence(self) -> str:
        where = f"{self.script} line {self.line}"
        call = _shown(self.call[:-1] + "()" if self.call.endswith("(") else self.call)      # View() rather than View(
        if self.kind == INSTALLS:
            return (f"{where} installs a package while it runs ({call}); the runs have no network and install nothing: copy the "
                    f"library into the dataset instead (certify vendor, Step 2b) and take the line out of the prepared copy")
        if self.kind == PERMANENT:
            return (f"{where} writes a Stata setting permanently ({call}); the certified runs keep it inside the run, so it never "
                    f"reaches this computer's own Stata or a reader's, but the setting then holds only from that line on: take "
                    f"`, permanently` out of the prepared copy, since a run has nothing to remember")
        return (f"{where} needs a person at the keyboard or a desktop program ({call}); the runs are plain Rscript and python3 with "
                f"their input closed: take it out of the prepared copy, or run it only when someone is there (R: if (interactive()); "
                f"Python: if sys.stdin.isatty())")


def advisories(files: Mapping[str, bytes]) -> list[Advisory]:
    """Every advisory over the author's code files, by path then line."""
    found: list[Advisory] = []
    for path in sorted(files):
        language = language_of(path)
        if language is None or path.startswith(constants.LIBRARY_ROOT) or is_capture_code(path):
            continue
        text = as_text(files[path])
        if text is None:
            continue
        found.extend(_advisories_in(path, language, without_comment_lines(text)))
    return found


def _advisories_in(path: str, language: str, text: str) -> list[Advisory]:
    found = []
    for number, line in enumerate(text.split("\n"), 1):
        for kind, patterns in ((INSTALLS, INSTALL_PATTERNS), (INTERACTIVE, INTERACTIVE_PATTERNS), (PERMANENT, PERMANENT_PATTERNS)):
            pattern = patterns.get(language)
            match = pattern.search(line) if pattern is not None else None
            if match is not None:
                found.append(Advisory(path, number, kind, match.group(0).strip()))
    return found


def _shown(call: str) -> str:
    return call if len(call) <= SHOWN_CALL else call[:SHOWN_CALL - 1] + "…"
