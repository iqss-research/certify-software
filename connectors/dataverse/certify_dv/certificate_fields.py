"""The Replication Certificate metadata fields as Dataverse stores them, in one of two shapes
(paper Appendix B, "The certification metadata field"); the values themselves are the shared
package's (certify_shared.fields).

"block" shape: the compound field "certificate" of the block "certification" (field names
follow dataverse/certification-metadata-block.tsv). Needs the block installed and, in
production, protected with a system key.

"standard" shape: fields every Dataverse installation already has, so nothing has to be
installed on the Dataverse side. An "Other Identifier" entry names the certificate (agency
"Replication Certificate", value the certificate's fingerprint), and a paragraph in "Notes"
carries the same values as "Label: value" lines between two marker lines. The author's own
identifiers and notes are kept.

"""
from __future__ import annotations

from typing import Any

from certify_shared.fields import FIELD_LABELS, MULTI_VALUED, VOCABULARY_FIELDS, Values, certificate_values

STANDARD_AGENCY = "Replication Certificate"
NOTE_BEGIN = "[Replication Certificate]"
NOTE_END = "[/Replication Certificate]"
NOTE_FOOTER = ("Written by the archive's certification service; the certificate bundle and the "
               "archive's public key are what a reader checks, not this text.")
CERTIFICATE_FILE_NAME = "replication-certificate.json"


def _field(name: str, value: Any, type_class: str = "primitive", multiple: bool = False) -> dict[str, Any]:
    return {"typeName": name, "multiple": multiple, "typeClass": type_class,
            "value": [str(v) for v in value] if multiple else str(value)}

# -- the block shape ---------------------------------------------------------------

def certificate_fields(**kwargs: Any) -> list[dict[str, Any]]:
    """The compound field for the protected block, from the same inputs as certificate_values()."""
    values = certificate_values(**kwargs)
    children: dict[str, dict[str, Any]] = {}
    for name, value in values.items():
        type_class = "controlledVocabulary" if name in VOCABULARY_FIELDS else "primitive"
        children[name] = _field(name, value, type_class, multiple=name in MULTI_VALUED)
    # The compound is declared "multiple" in the block: Dataverse's editMetadata with
    # replace=true clears and rewrites multiple-valued fields but leaves a filled
    # single-valued compound untouched (observed on Dataverse 6.11). One value is written.
    return [{"typeName": "certificate", "multiple": True, "typeClass": "compound", "value": [children]}]


# -- the standard shape ------------------------------------------------------------

def _text(value: Any) -> str:
    return ", ".join(str(v) for v in value) if isinstance(value, list) else str(value)


def certificate_note(values: Values) -> str:
    lines = [NOTE_BEGIN]
    for name, label in FIELD_LABELS.items():
        if name in values:
            lines.append(f"{label}: {_text(values[name])}")
    lines.append(NOTE_FOOTER)
    lines.append(NOTE_END)
    return "\n".join(lines)


def _strip_certificate_note(text: str) -> str:
    """The author's own notes, with any earlier certificate paragraph removed."""
    while NOTE_BEGIN in text:
        start = text.index(NOTE_BEGIN)
        end = text.find(NOTE_END, start)
        end = len(text) if end < 0 else end + len(NOTE_END)
        text = (text[:start] + text[end:])
    return text.strip()


def title_of(dataset_json: dict[str, Any]) -> str | None:
    """The dataset's title from its citation block; None when the record has none."""
    for field in _citation_fields(dataset_json):
        if field.get("typeName") == "title" and isinstance(field.get("value"), str):
            return field["value"].strip() or None
    return None


def _citation_fields(dataset_json: dict[str, Any]) -> list[dict[str, Any]]:
    version = dataset_json.get("latestVersion") or dataset_json
    blocks = version.get("metadataBlocks") or {}
    return list((blocks.get("citation") or {}).get("fields") or [])


def standard_fields(values: Values, dataset_json: dict[str, Any]) -> list[dict[str, Any]]:
    """The Other Identifier entries and the Notes text to write with replace=true: the author's
    existing entries and notes are carried over, an earlier certificate entry or paragraph is
    replaced."""
    existing = {f.get("typeName"): f for f in _citation_fields(dataset_json)}

    identifiers: list[dict[str, Any]] = []
    for entry in (existing.get("otherId") or {}).get("value") or []:
        if not isinstance(entry, dict):
            continue
        agency = str(((entry.get("otherIdAgency") or {}).get("value")) or "")
        if agency.startswith(STANDARD_AGENCY):
            continue
        identifiers.append(entry)
    certificate_hash = values.get("certificateHash")
    if certificate_hash:
        identifiers.append({
            "otherIdAgency": _field("otherIdAgency", STANDARD_AGENCY),
            "otherIdValue": _field("otherIdValue", certificate_hash),
        })

    own_notes = _strip_certificate_note(str((existing.get("notesText") or {}).get("value") or ""))
    note = certificate_note(values)
    notes_text = f"{own_notes}\n\n{note}" if own_notes else note

    fields: list[dict[str, Any]] = [
        {"typeName": "notesText", "multiple": False, "typeClass": "primitive", "value": notes_text},
    ]
    if identifiers:
        fields.append({"typeName": "otherId", "multiple": True, "typeClass": "compound", "value": identifiers})
    return fields


def certificate_values_from_standard_fields(dataset_json: dict[str, Any]) -> dict[str, str]:
    """Read the certificate paragraph back out of the Notes field."""
    labels_to_names = {label: name for name, label in FIELD_LABELS.items()}
    for field in _citation_fields(dataset_json):
        if field.get("typeName") != "notesText":
            continue
        text = str(field.get("value") or "")
        if NOTE_BEGIN not in text:
            return {}
        start = text.index(NOTE_BEGIN) + len(NOTE_BEGIN)
        end = text.find(NOTE_END, start)
        body = text[start:end if end >= 0 else len(text)]
        out: dict[str, str] = {}
        for line in body.splitlines():
            label, sep, value = line.partition(":")
            name = labels_to_names.get(label.strip())
            if sep and name and value.strip():
                out[name] = value.strip()
        return out
    return {}


# -- reading either shape --------------------------------------------------------------

def certificate_values_from_dataset(dataset_json: dict[str, Any], block: str = "certification") -> dict[str, str]:
    """Read the certificate fields back out of a dataset's JSON (latest version) as a flat
    {child field name: text} mapping, from the block if the dataset carries it, otherwise from
    the standard fields; empty if absent. A multi-valued child reads back as comma-separated text."""
    version = dataset_json.get("latestVersion") or dataset_json
    blocks = version.get("metadataBlocks") or {}
    fields = (blocks.get(block) or {}).get("fields") or []
    for field in fields:
        if field.get("typeName") != "certificate":
            continue
        value = field.get("value")
        compounds = value if isinstance(value, list) else [value]
        for compound in compounds:
            if isinstance(compound, dict):
                return {name: _text(child["value"]) for name, child in compound.items()
                        if isinstance(child, dict) and child.get("value") is not None}
    return certificate_values_from_standard_fields(dataset_json)
