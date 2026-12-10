"""The formal citation of a certified dataset as Dataverse spells it (the shared package composes
the "Certified" form and the sentence for the paper): Dataverse's citation route for the draft,
its "DRAFT VERSION" label replaced by the label the version will carry once published (V1 for a
dataset never published; after a release, the next major number, which is how the assistant
publishes), and the first author's family name from the citation block.
"""
from __future__ import annotations

from typing import Any

from certify_shared.citation import Citation, certified_citation, paper_sentence, year_of

from .certificate_fields import _citation_fields

DRAFT_LABEL = "DRAFT VERSION"                  # Dataverse's label for an unpublished version (English)


def version_label(dataset_json: dict[str, Any], latest_published: dict[str, Any] | None) -> str | None:
    """The label the draft will carry once published: V1 for a dataset never published; one more
    than the latest published major number otherwise; None when that number cannot be read."""
    if not dataset_json.get("publicationDate"):
        return "V1"
    major = (latest_published or {}).get("versionNumber")
    return f"V{major + 1}" if isinstance(major, int) else None


def first_author_family_name(dataset_json: dict[str, Any]) -> str | None:
    """The first author's family name: before the comma of Dataverse's "Family, Given", else the last word."""
    for field in _citation_fields(dataset_json):
        if field.get("typeName") != "author":
            continue
        for author in field.get("value") or []:
            name = str(((author or {}).get("authorName") or {}).get("value") or "").strip()
            if name:
                return name.split(",")[0].strip() if "," in name else name.split()[-1]
    return None


def compose(dataverse_citation: str, dataset_json: dict[str, Any], latest_published: dict[str, Any] | None) -> Citation:
    citation = certified_citation(dataverse_citation, version_label(dataset_json, latest_published), DRAFT_LABEL)
    family_name = first_author_family_name(dataset_json) or "the authors"
    year = year_of(citation) or "the year of publication"
    return Citation(citation, paper_sentence(family_name, year))
