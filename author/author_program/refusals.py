"""The refusals closing applies to the closed copy from the audit's families (paper 3.6 and
Appendix C; audit-patterns/README.md): an undeclared external reference (i); a deposited text
file naming a capture file's or the salt file's path (iii); a target launching a process with a
flag or environment that drops the runtime's startup hook, a deposited startup file that would
stand in for it, or code that sends work to other machines through a cluster launcher, where the
hook and the record cannot reach (viii; constants.json hook_dropping_flags; 5 October
2026). DRAFT patterns. The vendored library root is exempt,
as it is from the reading audit: its files are the author's installed libraries, whose tests and
demos launch what the analysis never does (2026-10-18).
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from pathlib import PurePosixPath

from rulebook import constants
from rulebook.audit import AuditResult, as_text, is_capture_code
from rulebook.classify import is_code, under_library_root

CAPTURE_PATH_PATTERN = re.compile(re.escape(constants.CAPTURE_FILE_PATTERN.split("{")[0]) + r"|" + re.escape(constants.SALT_FILE_PATH))
HOOK_DROPPING_PATTERNS = (                      # spelled as a shell line or as a list of quoted words
    re.compile(r"--(?:vanilla|no-init-file)\b"),                                          # R: the profile is not read
    re.compile(r"\bpython[0-9.]*\b[^\n]*?(?<![\w-])-[a-zA-Z]*[ISE][a-zA-Z]*\b"),           # Python: -I, -S or -E
    re.compile(r"\benv\s+-i\b"),                                                           # a shell launch with a cleared environment
    re.compile(r"\benv\s*=\s*(?:\{\s*\}|dict\(\s*\))"),                                  # a Python launch with a cleared environment
)
# a file of these names inside the tree would be read at a runtime's startup in place of, or before, the run's hook
STARTUP_FILE_NAMES = frozenset({"sitecustomize.py", "usercustomize.py", ".Rprofile", ".Renviron", "Rprofile.site", "Renviron.site", "profile.do"})
# work sent to other machines: the run observes one machine, and its hook files are not there
REMOTE_LAUNCH_PATTERNS = (
    re.compile(r"\b(?:sbatch|srun|salloc|qsub|bsub|mpirun|mpiexec)\b"),                      # cluster schedulers and MPI launchers
    re.compile(r"\bssh\s+(?:-\S+\s+)*\S+@\S+"),                                           # a login to another machine
)
COMMENT_LINE = re.compile(r"^\s*(?:#|\*|//)")                                                    # R and Python; Stata


def closing_refusals(files: Mapping[str, bytes], audit: AuditResult) -> list[str]:
    """Every refusal the closed copy meets, each with its Roman numeral from the paper."""
    problems = [f"(i) undeclared external reference: {script} reads {reference!r}{reference_hint(reference)}" for script, reference in audit.undeclared]
    for path in sorted(files):
        if is_capture_code(path) or under_library_root(path):
            continue        # a vendored library's files are the runtime's, as installed: exempt, as they are from the read patterns (2026-10-18)
        if PurePosixPath(path).name in STARTUP_FILE_NAMES:
            problems.append(f"(viii) {path} is a startup file that would stand in for the runtime's hook{startup_file_hint(path)}")
        text = as_text(files[path])
        if text is None:
            continue
        if CAPTURE_PATH_PATTERN.search(text):
            problems.append(f"(iii) {path} names a capture file's or the salt file's path")
        if is_code(path) and any(pattern.search(text) for pattern in HOOK_DROPPING_PATTERNS):
            problems.append(f"(viii) {path} launches a process with a flag or environment that drops the startup hook")
        if is_code(path) and _launches_remotely(text):
            problems.append(f"(viii) {path} sends work to other machines through a cluster launcher, where the run's startup hook and "
                            "record cannot reach; run everything on one machine")
    return problems


ADDRESS = re.compile(r"^[a-z][a-z0-9+.-]*://")


def reference_hint(reference: str) -> str:
    """Why the reference points outside the dataset, and the usual repair, for the author's assistant
    (2026-10-19: `../data` written as if the script ran from its own folder)."""
    if reference == ".." or reference.startswith(("../", "..\\")):
        return (" (it climbs above the dataset's root folder, where every run starts, or above the folder the script's own setwd() or chdir() "
                "named before it: spell the path from the root, 'data/x.csv' rather than '../data/x.csv')")
    if ADDRESS.match(reference):
        return " (an address on the network, which the runs cannot reach: download the file beforehand and deposit it, or declare it with certify declare so closing fetches it)"
    return " (a path of this computer alone: spell it from the dataset's root folder, or take out the setwd() or chdir() line)"


def startup_file_hint(path: str) -> str:
    if PurePosixPath(path).name in (".Rprofile", ".Renviron"):
        return "; take it out of the prepared copy (one that activates renv is replaced by certify vendor, which copies the libraries in)"
    return "; take it out of the prepared copy"


def _launches_remotely(text: str) -> bool:
    """A cluster launcher or a remote login on a line of code (a comment line does not count)."""
    return any(pattern.search(line) for line in text.split("\n") if not COMMENT_LINE.match(line) for pattern in REMOTE_LAUNCH_PATTERNS)
