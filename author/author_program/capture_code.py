"""The capture code as data: the DRAFT canonical files the closed copy carries, one per language
(schema-v1 capture/README.md). Their bytes are what finding 1 will compare against the schema's
frozen files once the schema holds them."""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path

from rulebook.languages import Language

CAPTURE_FOLDER = Path(__file__).resolve().parent / "capture"


def capture_files(languages: Iterable[Language]) -> dict[str, bytes]:
    """The added files of group c for the languages the targets run, by their path at the tree root."""
    return {language.capture_file: (CAPTURE_FOLDER / language.capture_file).read_bytes() for language in languages if language.runnable}
