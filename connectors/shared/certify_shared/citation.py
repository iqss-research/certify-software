"""The formal citation of a certified dataset, with "Certified" at the end, and what the author
is told to do with it (1 October 2026): it belongs in the paper's references, a
sentence goes in the text or the acknowledgments footnote, and most people also list the
replication dataset on their CV and link to it. The repository's own citation text comes in from
the connector; the draft's label is replaced by the version the dataset will carry once published.
"""
from __future__ import annotations

import html
import re
from dataclasses import dataclass

CERTIFIED = "Certified"
ADVICE = ("Put this sentence in your paper or in its acknowledgments footnote, and add the citation to your "
          "references. Most authors also list the replication dataset on their CV, in a data section or under the "
          "published article, and link to it from their website.")

_TAG = re.compile(r"<[^>]+>")
_YEAR = re.compile(r", (\d{4}), ")


@dataclass(frozen=True)
class Citation:
    citation: str          # the formal citation, "Certified" at the end
    sentence: str          # for the paper's text or its acknowledgments footnote
    advice: str = ADVICE

    def as_dict(self) -> dict[str, str]:
        return {"citation": self.citation, "sentence": self.sentence, "advice": self.advice}

    def as_text(self) -> str:
        return f"{self.citation}\n\n{self.sentence}\n\n{self.advice}"


def plain_text(marked_up: str) -> str:
    """A repository's citation may come with markup (a link around the address); the text alone."""
    return " ".join(html.unescape(_TAG.sub("", marked_up)).split())


def certified_citation(repository_citation: str, label: str | None, draft_label: str) -> str:
    """The repository's citation of the draft, as it will read once published, with "Certified" at the end."""
    text = plain_text(repository_citation)
    if label is not None:
        text = text.replace(draft_label, label)
    return f"{text}, {CERTIFIED}"


def year_of(citation: str) -> str | None:
    match = _YEAR.search(citation)
    return match.group(1) if match else None


def paper_sentence(family_name: str, year: str) -> str:
    return (f"All data and code necessary to replicate the results in this article are available in a certified "
            f"replication dataset; see {family_name} ({year}).")
