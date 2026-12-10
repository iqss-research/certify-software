"""The dependency audit (paper 2.3 and Appendix C; schema-v1/audit-patterns/README.md): a search of
the deposited files for what the scripts read and write, which scripts they call, and where they
reseed.

The schema's README names the pattern families and gives some expressions verbatim; the
pattern files it promises to freeze at designation are not in it yet. The expressions here are a
DRAFT set written from that description (22 September 2026); the author's program and
the checker both run this one module, so they cannot disagree.

Family 1 (reads and invocations) runs over the code files: a read of a file inside P* places that
file in the data group; a read of a path some deposited script writes is an intermediate result of
the run, neither data nor undeclared; a reference that points outside P* (an absolute path, a home
path, a drive, an address, a path climbing above the root) in a script the run executes is
undeclared (refusal i), unless it points under the dependency root where declared fetches land; a
relative reference that names nothing in P* and that no deposited script writes is unresolved, a
warning for the author, and the closure runs are the arbiter (a file the run needs and lacks fails
the step); so is an outside reference in a script the run never executes. A change of working
directory (setwd, os.chdir, Stata's cd) is read the same way. An invocation is an edge of the call
graph, and the files the run executes are the targets plus everything reachable from them; a
source() built from a literal prefix (sprintf, paste0, file.path) calls every code file under that
prefix. A line that is only a comment is not read by families 1 and 2 (2026-10-19: the audit
stopped packages that ran). Family 2 (writes) runs over the code files and lists
the paths they write. Family 3 (reseeds) runs over every text file whatever its extension and lists
each match as [path, line, form]: `masked` for a call the loading line re-maps through derive(s, k),
`unmasked` for a form it cannot re-map inside executed code, `unexecuted` for such a form elsewhere.
The capture code's own files are exempt; the vendored library root is exempt from families 1 and 2.
"""

from __future__ import annotations

import posixpath
import re
from collections.abc import Mapping
from dataclasses import dataclass, field

from . import constants
from .spellings import CURRENT, Spellings
from .classify import is_code

_QUOTED = r"""(?P<quote>["'])(?P<path>(?:(?!(?P=quote))[^\r\n])+)(?P=quote)"""      # the quote that opened closes: an apostrophe inside stays
_STATA_PREFIX = r"""^\s*(?:cap(?:ture)?\s+|qui(?:etly)?\s+|noi(?:sily)?\s+)*"""
_WRITE_MODES = frozenset("wax")


@dataclass(frozen=True)
class ReadPattern:
    """Family 1, reads: group `path` names the file; Python's open() also yields group `mode`."""
    expression: re.Pattern[str]


@dataclass(frozen=True)
class InvokePattern:
    """Family 1, invocations: group `path` names the script called; `module_syntax` when it is
    spelled as a Python module (dots for folders, no extension); `prefix` when it is the literal
    start of names built at run time, and every code file under it counts as called."""
    expression: re.Pattern[str]
    module_syntax: bool = False
    prefix: bool = False


@dataclass(frozen=True)
class ReseedPattern:
    """Family 3: `remapped` when the loading line re-maps this form through derive(s, k)."""
    expression: re.Pattern[str]
    remapped: bool


READ_PATTERNS: dict[str, tuple[ReadPattern, ...]] = {
    "R": (ReadPattern(re.compile(r"""\b(?:read\.[A-Za-z_.]+|readRDS|readLines|readr::read_[a-z_]+|read_[a-z_]+|fromJSON|load|scan)"""
                                 r"""\s*\(\s*(?:file\s*=\s*)?""" + _QUOTED)),),
    "python": (
        ReadPattern(re.compile(r"""\bopen\s*\(\s*""" + _QUOTED + r"""\s*(?:,\s*(?:mode\s*=\s*)?["'](?P<mode>[a-zA-Z+]*)["'])?""")),
        ReadPattern(re.compile(r"""\b(?:pd\.read_[a-z_]+|pandas\.read_[a-z_]+|read_[a-z_]+|np\.load(?:txt)?|numpy\.load(?:txt)?|json\.load"""
                               r"""|pickle\.load)\s*\(\s*""" + _QUOTED)),
    ),
    "stata": (
        ReadPattern(re.compile(_STATA_PREFIX + r"""use\s+"?(?P<path>[^"\r\n,]+?\.dta)"?""", re.MULTILINE)),
        ReadPattern(re.compile(_STATA_PREFIX + r"""(?:import delimited|import excel|insheet|infile)\b[^\r\n]*?"?"""
                               r"""(?P<path>[^"\s,]+\.(?:csv|tab|txt|xlsx|xls|dat|dta))"?""", re.MULTILINE)),
    ),
}
WRITE_PATTERNS: dict[str, tuple[re.Pattern[str], ...]] = {
    "R": (re.compile(r"""\b(?:write\.[A-Za-z_.]+|write_[a-z_]+|saveRDS|save\.image|save|ggsave|pdf|png|jpeg|tiff|bmp|svg|cairo_pdf|sink"""
                     r"""|writeLines|dev\.copy2pdf|stargazer|texreg|htmlreg|modelsummary|saveWorkbook)\s*\([^()\r\n]*?""" + _QUOTED),
          re.compile(r"""\bcat\s*\([^()\r\n]*?file\s*=\s*""" + _QUOTED)),
    "python": (re.compile(r"""\bopen\s*\(\s*""" + _QUOTED + r"""\s*,\s*(?:mode\s*=\s*)?["'][rb+]*[wax][a-zA-Z+]*["']"""),
               re.compile(r"""\.(?:to_csv|to_excel|to_parquet|to_pickle|to_json|to_stata|to_feather|savefig|save)\s*\(\s*""" + _QUOTED),
               re.compile(r"""\b(?:np|numpy)\.save(?:txt|z)?\s*\(\s*""" + _QUOTED)),
    "stata": (re.compile(_STATA_PREFIX + r"""(?:save|saveold|export delimited|export excel|outsheet|graph export|graph save|esttab|estout"""
                         r"""|outreg2?|putexcel|putdocx|tabout|log using)\b[^\r\n]*?"?(?P<path>[^"\s,]+\.[A-Za-z0-9]+)"?""", re.MULTILINE),),
}
# a change of the working directory, read like a reference: outside P* it is undeclared, a folder of P* is fine
CWD_PATTERNS: dict[str, tuple[re.Pattern[str], ...]] = {
    "R": (re.compile(r"""\bsetwd\s*\(\s*(?:dir\s*=\s*)?""" + _QUOTED),),
    "python": (re.compile(r"""\bos\.chdir\s*\(\s*""" + _QUOTED),),
    "stata": (re.compile(_STATA_PREFIX + r"""cd\s+"?(?P<path>[^"\r\n]+?)"?\s*$""", re.MULTILINE),),
}
INVOKE_PATTERNS: dict[str, tuple[InvokePattern, ...]] = {
    "R": (InvokePattern(re.compile(r"""\bsource\s*\(\s*""" + _QUOTED)),
          # source(sprintf("code/step_%03d.R", k)), source(paste0("code/", f)), source(file.path("code", f)): every code file under the literal prefix
          InvokePattern(re.compile(r"""\bsource\s*\(\s*(?:sprintf|paste0|paste|file\.path)\s*\(\s*["'](?P<path>[^"'\r\n%]*)"""), prefix=True)),
    "python": (InvokePattern(re.compile(r"""^\s*(?:from|import)\s+(?P<path>[A-Za-z_][\w.]*)""", re.MULTILINE), module_syntax=True),),
    "stata": (InvokePattern(re.compile(_STATA_PREFIX + r"""(?:do|run)\s+"?(?P<path>[^"\r\n,]+?\.do)"?""", re.MULTILINE)),),
}
_CODE_EXTENSION = "(?:" + "|".join(re.escape(extension.removeprefix(".")) for extension in constants.CODE_EXTENSIONS) + ")"
# a launch of a separate interpreter naming a deposited script (R system/system2, Python subprocess,
# Stata shell), in any language: the launched file is executed code, never a default target
LAUNCH_PATTERN = InvokePattern(re.compile(r"""\b(?:Rscript|python3?|stata(?:-mp|-se)?)\b['"]?[\s,]*['"]?(?P<path>[^"'\s;|&,]+\."""
                                          + _CODE_EXTENSION + r""")\b"""))
# Family 3 (DRAFT; docs/design/random-number-sources-v1.md lists every form with its source). The
# re-mapped forms are exactly the calls the capture code masks (certified_capture.R,
# certified_capture.py). The disclosed forms set or restore a stream the loading line cannot
# re-map: a saved state, a worker's or a cluster's stream, a generator's kind, a library with a
# generator of its own, the operating system's entropy, Stata's built-in seed.
RESEED_PATTERNS: tuple[ReseedPattern, ...] = (
    # R
    ReseedPattern(re.compile(r"""\bset\.seed\s*\("""), remapped=True),
    # the documented stream advance is a function of the seated stream, like set.seed itself; any other
    # assignment of .Random.seed restores a state the loading line cannot re-map
    ReseedPattern(re.compile(r"""\.Random\.seed\s*(?:<<-|<-|=)\s*(?:parallel::)?nextRNG(?:Sub)?Stream\s*\("""), remapped=True),
    ReseedPattern(re.compile(r"""\.Random\.seed\s*(?:<<-|<-|=)(?!\s*(?:parallel::)?nextRNG(?:Sub)?Stream\s*\()"""), remapped=False),
    ReseedPattern(re.compile(r"""\bassign\s*\(\s*["']\.Random\.seed["']"""), remapped=False),
    # a user-supplied generator escapes the mask; another kind (L'Ecuyer-CMRG for parallel work) is seeded by R from a
    # draw of the seated stream, so it is not a reseed (checked against R 4.5 on 5 October 2026)
    ReseedPattern(re.compile(r"""\bRNGkind\s*\([^)]*["']user"""), remapped=False),
    # parallel streams seeded through base::set.seed, which the loading line masks (checked on 5 October 2026: clusterSetRNGStream
    # and future's seed = <number> call it; without a number both continue the seated stream)
    ReseedPattern(re.compile(r"""\bclusterSetRNGStream\s*\(|\bfuture\.seed\s*=\s*[0-9]"""), remapped=True),
    ReseedPattern(re.compile(r"""\b(?:registerDoRNG|RNGseq|setSeed|set\.generator|dqset\.seed)\s*\("""), remapped=False),
    ReseedPattern(re.compile(r"""%dorng%"""), remapped=False),
    ReseedPattern(re.compile(r"""\btrainControl\s*\([^)]*\bseeds\s*="""), remapped=False),
    # (set.seed on a worker is re-mapped too: the run's startup hook reaches every process a step launches, and a
    # forked worker inherits the mask)
    # Python
    ReseedPattern(re.compile(r"""\b(?:random\.seed|random\.Random"""
                             r"""|(?:numpy|np)\.random\.(?:seed|default_rng|RandomState|Generator|PCG64|PCG64DXSM|MT19937|Philox|SFC64|SeedSequence)"""
                             r"""|torch\.manual_seed|torch\.cuda\.manual_seed(?:_all)?)\s*\("""), remapped=True),
    ReseedPattern(re.compile(r"""\b(?:random\.setstate|random\.SystemRandom|os\.urandom|torch\.Generator|torch\.set_rng_state|torch\.cuda\.set_rng_state(?:_all)?)\s*\("""),
                  remapped=False),
    ReseedPattern(re.compile(r"""\.(?:set_state\s*\(|bit_generator\.state\s*=)"""), remapped=False),      # numpy's, module or instance
    ReseedPattern(re.compile(r"""\b(?:jax\.random\.(?:key|PRNGKey)|(?:tf|tensorflow)\.random\.(?:set_seed|Generator\.from_seed|Generator)"""
                             r"""|cupy\.random\.(?:seed|RandomState|default_rng)|numba\.cuda\.random\.create_xoroshiro128p_states|randomgen\.\w+)\s*\("""),
                  remapped=False),                                                                   # libraries with a generator of their own
    ReseedPattern(re.compile(r"""\b(?:LGBM\w+|lgb\.\w+|lightgbm\.\w+|CatBoost\w+|catboost\.\w+)\s*\([^)]*\b(?:random_state|random_seed|seed)\s*="""),
                  remapped=False),
    # C, C++, CUDA, Fortran and Julia sources in the tree or in a vendored package: text the audit reads, naming a
    # generator of its own that no mask reaches (the compiled file itself is unaudited and sits in the artifact
    # manifest). DRAFT additions of 7 October 2026 (docs/design/random-number-sources-v1.md).
    ReseedPattern(re.compile(r"""\b(?:srand|srandom|srand48|seed48|lcong48|random_seed|arc4random_stir)\s*\("""), remapped=False),
    ReseedPattern(re.compile(r"""\bstd::(?:mt19937(?:_64)?|minstd_rand0?|ranlux(?:24|48)(?:_base)?|knuth_b|default_random_engine|random_device|seed_seq)\b"""),
                  remapped=False),
    ReseedPattern(re.compile(r"""\b(?:curandCreateGenerator|curandSetPseudoRandomGeneratorSeed|hiprandCreateGenerator)\s*\(|\bsitmo::"""), remapped=False),
    ReseedPattern(re.compile(r"""\b(?:Random\.seed!|MersenneTwister|Xoshiro256\*\*|Random\.default_rng)\s*\("""), remapped=False),       # Julia
    # Stata
    ReseedPattern(re.compile(_STATA_PREFIX + r"""set\s+(?:seed|rng|rngstate|rngstream|sortseed|sortrngstate)\b""", re.MULTILINE), remapped=False),
    ReseedPattern(re.compile(r"""\b(?:bootstrap|simulate|permute|bsample|boottest|ritest|parallel)\b[^\r\n]*\b(?:seed|seeds)\s*\("""), remapped=False),
    ReseedPattern(re.compile(r"""\brseed\s*\("""), remapped=False),                                  # Mata, bayesmh, mi impute
    ReseedPattern(re.compile(r"""\brngstate\s*\(\s*[^)\s]"""), remapped=False),                     # Mata's rngstate(state) sets; rngstate() only asks (2026-11-09)
)


# Family 1's last item: author code that names, by name, one of the settings the certified run rests
# on: the two seed settings and the variables that carry the startup hook (schema constants.json
# hook_record, 2026-09-07; the paper's S2.3 and S9). Such a reference marks the certificate rather
# than being disclosed; the mark is unmasked-reseed (2026-10-05), since once code has
# reached the seed value or the hook the program can no longer vouch that every seed was re-mapped.
# Only code files are searched, and a line that is only a comment does not count; the capture code,
# which reads the settings by design, is exempt like the rest of the audit.
SETTING_READ_FORM = "setting_read"
SETTING_READ_PATTERN = re.compile(r"\b(?:CERTIFIED_SEED|CERTIFIED_STEP|CERTIFIED_DEPTH|CERTIFIED_LOADED|R_PROFILE_USER|R_ENVIRON_USER|PYTHONPATH|PYTHONNOUSERSITE|S_ADO)\b")
_COMMENT_LINE = re.compile(r"^\s*(?:#|//|\*|/\*)")
# a path under the dependency root named anywhere in a script, in a variable or a join: the step reads a declared
# dependency, whichever call takes the path (2026-10-20: `base = ".certified/deps/licensed/corpus"; os.listdir(base)`)
_DEPENDENCY_MENTION = re.compile(re.escape(constants.DEPENDENCY_ROOT) + r"""[^\s"'()\[\]{},;]*""")


@dataclass
class AuditResult:
    data_paths: list[str] = field(default_factory=list)              # files of P* the scripts read: group d (paper 2.1)
    written: list[str] = field(default_factory=list)                 # paths the scripts write: the run's intermediate results and outputs
    undeclared: list[tuple[str, str]] = field(default_factory=list)  # (script, reference) pointing outside P*, in a script the run executes: refusal i
    unresolved: list[tuple[str, str, str]] = field(default_factory=list)   # (script, reference, why): a warning, the closure runs decide
    invoked: list[tuple[str, str]] = field(default_factory=list)     # (script, script it calls), both inside P*
    reachable: list[str] = field(default_factory=list)               # the files the run executes: targets and what they call
    reseeds: list[list[str | int]] = field(default_factory=list)     # [path, line, form], by path then line
    dependency_reads: dict[str, list[str]] = field(default_factory=dict)  # script -> the paths under the dependency root it reads


@dataclass(frozen=True)
class Script:
    """A code file families 1 and 2 search: its path, its language and its text with the lines
    that are only a comment blanked (the line count kept)."""
    path: str
    language: str
    text: str


NOT_IN_FOLDER = "not in the folder, and no deposited script is seen to write it"
NO_SUCH_FOLDER = "no folder of the deposit"
NOT_EXECUTED = "outside the folder, in a script the run does not execute"


def audit(files: Mapping[str, bytes], spellings: Spellings = CURRENT) -> AuditResult:
    """Families 1, 2 and 3 over a closed replication dataset P*, given as its files by path."""
    texts = {p: t for p, d in files.items() if not is_capture_code(p) and (t := as_text(d)) is not None}
    scripts = _scripts(texts)
    written = {path for script in scripts for path in _writes(script, files, spellings)}
    data: set[str] = set()
    outside: list[tuple[str, str]] = []
    unresolved: list[tuple[str, str, str]] = []
    edges: dict[str, set[str]] = {}
    dependency_reads: dict[str, list[str]] = {}
    for script in scripts:
        found = _reads(script, files, written, spellings)
        data |= found.data
        outside.extend(found.outside)
        unresolved.extend(found.unresolved)
        if found.dependencies:
            dependency_reads[script.path] = sorted(found.dependencies)
        called = _invocations(script, files)
        if called:
            edges[script.path] = called
    targets = targets_of(files)
    reachable = sorted(_reachable(targets, edges))
    executed = set(reachable)
    runs = executed if targets else {script.path for script in scripts}      # without a target list nothing says which scripts run: all do
    undeclared = _once([entry for entry in outside if entry[0] in runs])
    unresolved += [(script, reference, NOT_EXECUTED) for script, reference in outside if script not in runs]
    return AuditResult(
        data_paths=sorted(data),
        written=sorted(written),
        undeclared=undeclared,
        unresolved=_once(unresolved),
        invoked=sorted((caller, called) for caller, targets in edges.items() for called in targets),
        reachable=reachable,
        reseeds=[entry for path in sorted(texts) for entry in _seed_lines(path, texts[path], path in executed)],
        dependency_reads=dependency_reads,
    )


def _once(entries: list) -> list:
    """Each entry once, in order of first appearance."""
    seen: set = set()
    return [entry for entry in entries if not (entry in seen or seen.add(entry))]


def _seed_lines(path: str, text: str, executed: bool) -> list[list[str | int]]:
    """Family 3's reseed lines and, in a code file, family 1's references to the run's settings, by line."""
    found = _reseeds(path, text, executed)
    if language_of(path) is not None:
        found.extend(_setting_reads(path, text, executed))
        found.sort(key=lambda entry: entry[1])
    return found


def _scripts(texts: Mapping[str, str]) -> list[Script]:
    """The code files outside the vendored library root, in path order, each with its comment-only lines blanked."""
    return [Script(path, language, without_comment_lines(texts[path])) for path in sorted(texts)
            if (language := language_of(path)) is not None and not path.startswith(constants.LIBRARY_ROOT)]


def without_comment_lines(text: str) -> str:
    """The text with every line that is only a comment (R and Python `#`, Stata `*` and `//`)
    made empty, its line ending kept: a commented-out read is not a read."""
    return "\n".join("" if _COMMENT_LINE.match(line) else line for line in text.split("\n"))


# ---- what counts as a script, as text, as a target ------------------------------------------------

def language_of(path: str) -> str | None:
    """The language of a code file by its extension (constants.LANGUAGE_BY_EXTENSION); None for any other file."""
    for extension, language in constants.LANGUAGE_BY_EXTENSION.items():
        if path.endswith(extension):
            return language
    return None


def as_text(data: bytes) -> str | None:
    """The file as text, or None for a binary file (a NUL byte, or bytes that are not UTF-8)."""
    if b"\x00" in data:
        return None
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return None


def is_capture_code(path: str) -> bool:
    return posixpath.basename(path) in constants.CAPTURE_CODE_FILES


def targets_of(files: Mapping[str, bytes]) -> list[str]:
    """The deposited target list, in execution order, each line stripped of surrounding spaces;
    empty when the tree carries none."""
    data = files.get(constants.TARGET_ORDER_PATH)
    if data is None:
        return []
    # A byte that is not UTF-8 is replaced, not refused: the author's program and the checker both
    # read the list here, and refusing would change what the audit finds reachable.
    return [line.strip() for line in data.decode("utf-8", errors="replace").splitlines() if line.strip()]


# ---- resolving a reference ---------------------------------------------------------------------------

def _plain(reference: str) -> str:
    return posixpath.normpath(reference[2:] if reference.startswith("./") else reference)


def resolve(reference: str, script: str, files: Mapping[str, bytes]) -> str | None:
    """The file of P* a reference names: tried as the working directory (the tree root) resolves
    it, then relative to the script's own folder. None when neither is in P*, and for a reference
    that points outside."""
    if is_outside(reference):
        return None
    for candidate in _candidates(reference, script):
        if candidate in files:
            return candidate
    return None


def _candidates(reference: str, script: str) -> tuple[str, str]:
    return _plain(reference), posixpath.normpath(posixpath.join(posixpath.dirname(script), reference))


_DRIVE = re.compile(r"^[A-Za-z]:[\\/]")


def is_outside(reference: str) -> bool:
    """A reference that cannot name a file of P*: an absolute path, a home path, a drive, an
    address, or a path climbing above the tree root."""
    if reference.startswith(("/", "~", "\\\\")) or "://" in reference or _DRIVE.match(reference):
        return True
    plain = _plain(reference)
    return plain == ".." or plain.startswith("../")


def names_a_folder(reference: str, script: str, files: Mapping[str, bytes]) -> bool:
    """Whether a working-directory change names a folder of P* (one holding a file)."""
    for candidate in _candidates(reference, script):
        prefix = "" if candidate in (".", "") else candidate.rstrip("/") + "/"
        if prefix == "" or any(path.startswith(prefix) for path in files):
            return True
    return False


def under_dependency_root(reference: str) -> bool:
    """A read of a declared dependency, fetched to the dependency root at run time (paper 2.3)."""
    return _plain(reference).startswith(constants.DEPENDENCY_ROOT)


# ---- the families ----------------------------------------------------------------------------------------

def _writes(script: Script, files: Mapping[str, bytes], spellings: Spellings = CURRENT) -> set[str]:
    folders = _working_folders(script, files, spellings)
    return {_plain(from_working_folder(match.group("path"), folders, match.start()))
            for pattern in WRITE_PATTERNS[script.language] for match in pattern.finditer(script.text)}


@dataclass
class _Reads:
    """What family 1 found in one script: the files of P* it reads (the data group, code excluded),
    the references pointing outside P* (neither under the dependency root nor written by the run),
    the references that name nothing (a warning), and the paths under the dependency root it reads."""
    data: set[str] = field(default_factory=set)
    outside: list[tuple[str, str]] = field(default_factory=list)
    unresolved: list[tuple[str, str, str]] = field(default_factory=list)
    dependencies: set[str] = field(default_factory=set)


def _reads(script: Script, files: Mapping[str, bytes], written: set[str], spellings: Spellings = CURRENT) -> _Reads:
    found = _Reads()
    folders = _working_folders(script, files, spellings)
    for pattern in READ_PATTERNS[script.language]:
        for match in pattern.expression.finditer(script.text):
            mode = match.groupdict().get("mode")
            if mode and _WRITE_MODES & set(mode):
                continue                                          # open(path, "w") is a write: family 2
            reference = match.group("path")
            from_root = from_working_folder(reference, folders, match.start())
            resolved = resolve(from_root, script.path, files)
            if resolved is not None:
                if not is_code(resolved):
                    found.data.add(resolved)
            elif under_dependency_root(from_root):
                found.dependencies.add(_plain(from_root))
            elif _plain(from_root) in written:
                continue                                          # an intermediate result of the run
            elif is_outside(from_root):
                found.outside.append((script.path, reference))
            else:
                found.unresolved.append((script.path, reference, NOT_IN_FOLDER))
    if spellings.has("held-folder-read"):
        for match in _DEPENDENCY_MENTION.finditer(script.text):
            found.dependencies.add(_plain(match.group(0)))
    for position, reference in _working_directory_changes(script):
        from_root = from_working_folder(reference, folders, position)
        if is_outside(from_root):
            found.outside.append((script.path, reference))
        elif not names_a_folder(from_root, script.path, files):
            found.unresolved.append((script.path, reference, NO_SUCH_FOLDER))
    return found


def _working_directory_changes(script: Script) -> list[tuple[int, str]]:
    """Each change of the working directory the script spells out, (position, folder), in order."""
    return sorted((match.start(), match.group("path").strip()) for pattern in CWD_PATTERNS[script.language] for match in pattern.finditer(script.text))


def _working_folders(script: Script, files: Mapping[str, bytes], spellings: Spellings = CURRENT) -> list[tuple[int, str]]:
    """Where the script's working directory stands after each change that names a folder of P*:
    (position, the folder from the root), each judged from the one before it, so a later reference
    is read from there, as the run reads it (2026-10-21: after setwd("data/maps")
    a read of "../../data/maps/cities/x.csv" stays inside the root, and was refused as climbing)."""
    folders: list[tuple[int, str]] = []
    if not spellings.has("working-folder-reads"):
        return folders                                   # before 21 October 2026 every reference was read from the root
    for position, reference in _working_directory_changes(script):
        candidate = from_working_folder(reference, folders, position)
        if not is_outside(candidate) and names_a_folder(candidate, script.path, files):
            folders.append((position, _plain(candidate)))
    return folders


def from_working_folder(reference: str, folders: list[tuple[int, str]], position: int) -> str:
    """The reference as it stands from the root, read from the working folder the script set
    before `position`; one that cannot be relative (absolute, home, drive, address) as given."""
    base = next((folder for at, folder in reversed(folders) if at < position), "")
    if base in ("", ".") or reference.startswith(("/", "~", "\\\\")) or "://" in reference or _DRIVE.match(reference):
        return reference
    return posixpath.normpath(posixpath.join(base, reference))


def _invocations(script: Script, files: Mapping[str, bytes]) -> set[str]:
    """The code files of P* the script calls or launches: its edges of the call graph."""
    called: set[str] = set()
    for pattern in INVOKE_PATTERNS[script.language] + (LAUNCH_PATTERN,):
        for match in pattern.expression.finditer(script.text):
            reference = match.group("path")
            if pattern.prefix:
                called |= _under_prefix(reference, script.path, files)
                continue
            if pattern.module_syntax:
                reference = reference.replace(".", "/") + ".py"
            resolved = resolve(reference, script.path, files)
            if resolved is not None and is_code(resolved):
                called.add(resolved)
    return called


def _under_prefix(prefix: str, script: str, files: Mapping[str, bytes]) -> set[str]:
    """The code files of P* whose path starts with the literal prefix of a name built at run time,
    from the root or from the script's folder; a prefix naming a folder takes everything under it."""
    if is_outside(prefix) or not prefix.strip():
        return set()
    starts = []
    for candidate in _candidates(prefix, script):
        starts += [candidate, candidate.rstrip("/") + "/"]
    return {path for path in files if is_code(path) and any(path.startswith(start) for start in starts)}


def _reachable(targets: list[str], edges: Mapping[str, set[str]]) -> set[str]:
    seen: set[str] = set()
    queue = list(targets)
    while queue:
        path = queue.pop()
        if path in seen:
            continue
        seen.add(path)
        queue.extend(edges.get(path, ()))
    return seen


def _setting_reads(path: str, text: str, executed: bool) -> list[list[str | int]]:
    found: list[list[str | int]] = []
    for number, line in enumerate(text.split("\n"), start=1):
        if _COMMENT_LINE.match(line) or not SETTING_READ_PATTERN.search(line):
            continue
        found.append([path, number, SETTING_READ_FORM if executed else "unexecuted"])
    return found


def _reseeds(path: str, text: str, executed: bool) -> list[list[str | int]]:
    found: list[list[str | int]] = []
    for pattern in RESEED_PATTERNS:
        for match in pattern.expression.finditer(text):
            line = text.count("\n", 0, match.start()) + 1
            form = "masked" if pattern.remapped else ("unmasked" if executed else "unexecuted")
            found.append([path, line, form])
    found.sort(key=lambda entry: entry[1])
    return found
