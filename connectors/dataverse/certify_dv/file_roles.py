"""What each file of a packed replication dataset is, in a few words: for the description of
every copy shown beside the packed file, for the packed file's own description, and for the
files page (after the demonstration of 10 November 2026: a reader wants to know
what each file is before taking it). Everything here is read from the pack alone. The entry
scripts and their order come from closing's own list (.certified/targets.txt); the README and
the files the program placed are known by name; the rest by extension and folder. When the
README has a sentence that names a file, that sentence is quoted with the file."""
from __future__ import annotations

import re
from collections.abc import Iterator, Mapping
from dataclasses import dataclass

TARGETS_PATH = ".certified/targets.txt"       # closing's list of the entry scripts, one per line, in run order
CAPSULE_PATH = "environment.json"             # rulebook.constants.CAPSULE_PATH: the settings record closing writes
CAPTURE_PREFIX = "certified_capture."         # the capture code closing places at the root, one file per language
BOOKKEEPING_PREFIX = ".certified/"            # closing's own folder: the copied libraries, the captured estimates

LANGUAGES = {".py": "Python", ".r": "R", ".do": "Stata", ".ado": "Stata", ".jl": "Julia", ".m": "MATLAB or Octave", ".sas": "SAS",
             ".sh": "shell", ".rmd": "R Markdown", ".qmd": "Quarto", ".ipynb": "Jupyter", ".stan": "Stan", ".sql": "SQL"}
DATA = {".csv": "CSV", ".tsv": "tab-separated", ".dta": "Stata", ".sav": "SPSS", ".por": "SPSS", ".sas7bdat": "SAS", ".xpt": "SAS transport",
        ".rds": "R", ".rda": "R", ".rdata": "R", ".xlsx": "Excel", ".xls": "Excel", ".json": "JSON", ".parquet": "Parquet",
        ".feather": "Feather", ".arrow": "Arrow", ".dat": "plain data", ".nc": "NetCDF", ".h5": "HDF5", ".hdf5": "HDF5",
        ".sqlite": "SQLite", ".db": "SQLite", ".shp": "shapefile", ".geojson": "GeoJSON", ".fst": "fst"}
FIGURES = {".pdf": "PDF", ".png": "PNG", ".jpg": "JPEG", ".jpeg": "JPEG", ".svg": "SVG", ".eps": "EPS", ".tif": "TIFF", ".tiff": "TIFF", ".gif": "GIF"}
DOCUMENTS = {".md": "Markdown", ".txt": "plain text", ".tex": "LaTeX", ".bib": "BibTeX", ".docx": "Word", ".doc": "Word",
             ".html": "HTML", ".htm": "HTML", ".rtf": "RTF", ".log": "log", ".yaml": "YAML", ".yml": "YAML", ".toml": "TOML"}
ARCHIVES = {".zip", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".tar"}
RESULT_FOLDERS = {"out", "output", "outputs", "results", "result", "figures", "figs", "fig", "tables", "logs", "log", "estimates"}
SENTENCE_LIMIT = 240


@dataclass(frozen=True)
class Role:
    kind: str       # readme, entry_script, script, data, result, figure, document, program, other
    short: str      # for a listing: "entry script 1 of 2, Python"
    words: str      # a sentence for the file's own description, with the README's sentence about it when there is one


def roles_of(files: Mapping[str, bytes]) -> dict[str, Role]:
    """Every file's role, hidden entries included (callers choose what to show)."""
    targets = entry_scripts(files)
    readme = readme_of(files)
    readme_path, text = readme if readme else (None, "")
    roles: dict[str, Role] = {}
    for path in files:
        role = _bare_role(path, targets, readme_path)
        said = sentence_about(path, text) if text and path != readme_path else None
        roles[path] = Role(role.kind, role.short, f'{role.words} The README says: "{said}"' if said else role.words)
    return roles


def entry_scripts(files: Mapping[str, bytes]) -> list[str]:
    """The entry scripts in run order, from closing's list; empty when the pack has none."""
    raw = files.get(TARGETS_PATH)
    if raw is None:
        return []
    return [line.strip() for line in raw.decode("utf-8", "replace").splitlines() if line.strip()]


def readme_of(files: Mapping[str, bytes]) -> tuple[str, str] | None:
    """The README's path and text: the one nearest the root, by name (README, readme.md, Read_me.txt...)."""
    candidates = sorted((path for path in files if _is_readme(path)), key=lambda path: (path.count("/"), path))
    if not candidates:
        return None
    return candidates[0], files[candidates[0]].decode("utf-8", "replace")


def sentence_about(path: str, text: str, limit: int = SENTENCE_LIMIT) -> str | None:
    """The first sentence of the README that names the file, by its path or by its bare name as a
    whole word (so "turnout.csv" is not found inside "prepared/turnout.csv")."""
    names = [path, path.rsplit("/", 1)[-1]]
    patterns = [re.compile(r"(?<![\w./-])" + re.escape(name) + r"(?![\w-])") for name in names]
    for sentence in _sentences(text):
        if any(pattern.search(sentence) for pattern in patterns):
            return _shortened(sentence, limit)
    return None


def _bare_role(path: str, targets: list[str], readme_path: str | None) -> Role:
    folder, _, name = path.rpartition("/")
    extension = _extension(name)
    if path == readme_path:
        return Role("readme", "the README", "The README: the author's description of the files and how to run them.")
    if path in targets:
        return _entry_script(targets.index(path) + 1, len(targets), LANGUAGES.get(extension))
    if path.startswith(BOOKKEEPING_PREFIX):
        return Role("program", "placed by Certify", "Closing's own bookkeeping, placed by Certify: not the author's.")
    if folder == "" and name.startswith(CAPTURE_PREFIX):
        return Role("program", "placed by Certify", "Placed by Certify when the dataset was closed: the capture code the scripts load "
                                                    "so that the run is recorded. Not the author's.")
    if path == CAPSULE_PATH:
        return Role("program", "placed by Certify", "Placed by Certify when the dataset was closed: the record of the computer's "
                                                    "settings the run was made under. Not the author's.")
    if extension in LANGUAGES:
        language = LANGUAGES[extension]
        return Role("script", f"{language} script", f"A script in {language}, not an entry script: it runs only if one of them calls it.")
    in_results = any(part.lower() in RESULT_FOLDERS for part in folder.split("/") if part)
    if extension in FIGURES:
        kind = FIGURES[extension]
        if in_results:
            return Role("result", f"saved figure, {kind}", f"A saved figure or table in {kind} format, in the folder {folder}.")
        return Role("figure", f"{kind} file", f"A {kind} file.")
    if extension in DATA:
        kind = DATA[extension]
        if in_results:
            return Role("result", f"saved result, {kind}", f"A saved result in {kind} format, in the folder {folder}.")
        return Role("data", f"data, {kind}", f"A data file in {kind} format.")
    if extension in DOCUMENTS:
        kind = DOCUMENTS[extension]
        if in_results:
            return Role("result", f"saved output, {kind}", f"A saved output in {kind} format, in the folder {folder}.")
        return Role("document", f"{kind} file", f"A {kind} file.")
    if extension in ARCHIVES:
        return Role("other", "compressed archive", "A compressed archive, certified as it is, unopened.")
    if in_results:
        return Role("result", "saved output", f"A saved output in the folder {folder}.")
    return Role("other", "file", "A file of the replication folder.")


def _entry_script(number: int, count: int, language: str | None) -> Role:
    spoken = f" in {language}" if language else ""
    if count == 1:
        return Role("entry_script", "the entry script" + (f", {language}" if language else ""),
                    f"The entry script{spoken}: the one the certified run runs.")
    order = "first" if number == 1 else "last" if number == count else _ordinal(number)
    return Role("entry_script", f"entry script {number} of {count}" + (f", {language}" if language else ""),
                f"Entry script {number} of {count}{spoken}, run {order} in the certified run.")


def _is_readme(path: str) -> bool:
    stem = path.rsplit("/", 1)[-1].split(".", 1)[0].lower()
    return stem in ("readme", "read_me", "read-me")


def _extension(name: str) -> str:
    dot = name.rfind(".")
    return name[dot:].lower() if dot > 0 else ""


def _ordinal(number: int) -> str:
    words = {2: "second", 3: "third", 4: "fourth", 5: "fifth", 6: "sixth", 7: "seventh", 8: "eighth", 9: "ninth", 10: "tenth"}
    return words.get(number, f"as number {number}")


def _sentences(text: str) -> Iterator[str]:
    """Sentences, paragraph by paragraph: a paragraph ends at a blank line, a sentence at . ! or ?
    followed by white space; line breaks inside a paragraph are spaces."""
    for paragraph in re.split(r"\n\s*\n", text):
        flat = " ".join(paragraph.split())
        for sentence in re.split(r"(?<=[.!?])\s+", flat):
            if sentence:
                yield sentence


def _shortened(sentence: str, limit: int) -> str:
    if len(sentence) <= limit:
        return sentence
    cut = sentence[:limit].rsplit(" ", 1)[0]
    return cut.rstrip(",;:") + "…"
