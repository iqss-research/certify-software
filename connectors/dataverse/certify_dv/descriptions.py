"""The words the service writes into Dataverse's file descriptions: the packed file's (whose
files these are, what the file is, what it holds with a word on each file, the README's text,
where the readable copies and the certificate are) and each shown copy's (what the file is, and
that the certified copy is inside the packed file). The questions a depositor or a curator asks
("what is this file, can I delete it, where are my files, where are the results?") are answered
here: what the contents are, the list of the files, the README's text."""
from __future__ import annotations

from collections.abc import Mapping, Sequence

from .file_roles import Role, readme_of
from .loose_files import FOLDER_WORDS, hidden

LISTED_FILES = 40            # how many of the packed files the description names, each with a word on what it is
README_QUOTE = 1200          # how much of the README the description quotes


def package_description(*, title: str | None, files: Mapping[str, bytes], roles: Mapping[str, Role], package_hash: str,
                        packed_size: int, files_url: str, shown: int, shown_folders: Sequence[str], restricted: bool) -> str:
    """The packed file's description. `files` is the pack's content (empty when it could not be
    read), `shown` how many copies are shown beneath the file and `shown_folders` the places they
    sit in (loose_files.folders_used), `files_url` the service's page where the files can be read
    once the certificate is sealed."""
    listed = [path for path in files if not hidden(path)]
    whose = f'The certified replication files of "{title}", exactly as certified' if title else "Your replication folder exactly as it was certified"
    bookkeeping = " and the program's own bookkeeping" if len(files) > len(listed) else ""
    parts = [f"{whose}, with the code, data and any saved results: one plain, uncompressed file holding the folder's "
             f"{len(listed)} files{bookkeeping} ({packed_size / 1_000_000:.1f} MB)."]
    if restricted:
        parts.append("Restricted: request access from the dataset's owner.")
    if listed:
        named = "; ".join(f"{path} ({roles[path].short})" if path in roles else path for path in listed[:LISTED_FILES])
        rest = f"; and {len(listed) - LISTED_FILES} more" if len(listed) > LISTED_FILES else ""
        parts.append(f"Inside: {named}{rest}.")
    readme = readme_of(files)
    if readme is not None:
        parts.append(readme_quote(*readme))
    if shown:
        where = ", ".join(FOLDER_WORDS[folder] for folder in shown_folders)
        parts.append(f"Each of these files is also shown beneath this one, for reading: {where}, with the author's own folders "
                     "inside them (the Tree view of the file list browses them by folder).")
    if not restricted:
        parts.append(f"Once the certificate is sealed, every file can be read or downloaded one by one, or all together as a zip, at {files_url}.")
    parts.append("The certificate names this file by its fingerprint, and publishing requires it unchanged, so do not delete or "
                 "replace it. Unpack it with the free checker (rulebook unpack) or any reader of the format. The certificate, "
                 "with its grade and the record of the certified run (every step's inputs, outputs and transcript), is in the "
                 "Replication Certificate section under Metadata on the dataset's page, which links to the certificate bundle "
                 f"at the archive. SHA-256 {package_hash}.")
    return " ".join(parts)


def readme_quote(path: str, text: str, limit: int = README_QUOTE) -> str:
    """The README's text, whole when it fits the quote's length, else its beginning cut at a line end."""
    body = text.strip()
    if len(body) <= limit:
        return f"{path} reads: {body}"
    head = body[:limit]
    newline = head.rfind("\n", limit // 2)
    if newline > 0:
        head = head[:newline]
    return f"{path} begins: {head.rstrip()} … (the file continues)."


def shown_description(role: Role, package_filename: str) -> str:
    """A shown copy's description: what the file is, and that the certified copy is in the packed file."""
    return (f"{role.words} A copy for reading; the certified copy is inside {package_filename}, and publishing checks that "
            "this copy still matches it, so replace it only by certifying again.")
