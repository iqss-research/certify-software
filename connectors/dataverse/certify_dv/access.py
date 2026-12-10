"""How this service touches one draft dataset: with an API token (the author's, or the service
account's), or with the signed URLs Dataverse handed the Certify tool when the author launched
it from the dataset page."""
from __future__ import annotations

from typing import Any

from .dataverse import DataverseClient


# What "Update Metadata For a Dataset" takes back: the metadata blocks and the version's terms, not
# the version's own bookkeeping (id, state, files), which the GET also returns.
VERSION_KEYS_WRITTEN_BACK = frozenset({
    "metadataBlocks", "license", "termsOfUse", "termsOfAccess", "fileAccessRequest", "dataAccessPlace", "originalArchive",
    "availabilityStatus", "contactForAccess", "sizeOfCollection", "studyCompletion", "confidentialityDeclaration",
    "specialPermissions", "restrictions", "citationRequirements", "depositorRequirements", "conditions", "disclaimer",
})


class DatasetAccess:
    def __init__(self, base: DataverseClient, registration: dict[str, Any] | None, service_token: str | None) -> None:
        self.reg = registration or {}
        self.signed_urls: dict[str, dict[str, Any]] = {}
        if self.reg.get("mode") == "signed":
            self.signed_urls = {u["name"]: u for u in self.reg.get("signed_urls", []) if u.get("name")}
        token = self.reg.get("dataverse_token") if self.reg.get("mode") == "token" else None
        self.client = base.with_token(token or service_token)
        self.has_auth = bool(token or service_token or self.signed_urls)

    def signed(self, name: str) -> str | None:
        entry = self.signed_urls.get(name)
        return entry.get("signedUrl") if entry else None

    def dataset(self, pid: str) -> dict[str, Any]:
        url = self.signed("getDataset")
        if url:
            return self.client.request("GET", "", url=url, token=False)
        return self.client.dataset(pid)

    def citation(self, pid: str, version: str = ":draft") -> str | None:
        """Dataverse's citation of one version (the draft, or :latest-published once the dataset
        has no draft); None on the guided path, whose signed URLs do not cover it."""
        return None if self.signed_urls else self.client.citation(pid, version)

    def latest_published(self, pid: str) -> dict[str, Any] | None:
        return None if self.signed_urls else self.client.latest_published(pid)

    def publish(self, pid: str, kind: str) -> Any:
        """Publish the draft as a major or minor version (the service's own datasets, such as the snapshot's)."""
        return self.client.publish(pid, kind)

    def draft_files(self, pid: str) -> list[dict[str, Any]]:
        url = self.signed("listDraftFiles")
        if url:
            return self.client.request("GET", "", url=url, token=False)
        return self.client.draft_files(pid)

    def add_file(self, pid: str, filename: str, content: bytes, description: str | None,
                 content_type: str = "application/octet-stream", restrict: bool = False,
                 directory_label: str | None = None) -> list[dict[str, Any]]:
        return self.client.add_file(pid, filename, content, tab_ingest=False, description=description,
                                    content_type=content_type, url=self.signed("addFile"), restrict=restrict,
                                    directory_label=directory_label)

    def delete_file(self, file_id: int | str) -> Any:
        return self.client.delete_file(file_id)

    def restrict_file(self, file_id: int | str) -> Any:
        return self.client.restrict_file(file_id, True)

    def set_terms_of_access(self, pid: str, text: str, *, block: str | None = None, system_metadata_key: str | None = None) -> bool:
        """The version's Terms of Access and Request Access on (paper S3.5: the repository's access
        control governs who holds the restricted files). False when this access has only the
        tool's signed URLs, which do not cover the version's terms."""
        if self.signed_urls:
            return False
        version = {key: value for key, value in self.client.draft_version(pid).items() if key in VERSION_KEYS_WRITTEN_BACK}
        version["termsOfAccess"] = text
        version["fileAccessRequest"] = True
        self.client.update_draft_version(pid, version, block=block, system_metadata_key=system_metadata_key)
        self.client.allow_access_requests(pid, True)
        return True

    def download_file(self, file_id: int | str) -> bytes:
        return self.client.download_file(file_id)

    def edit_metadata(self, pid: str, fields: list[dict[str, Any]], block: str | None, system_metadata_key: str | None) -> Any:
        return self.client.edit_metadata(pid, fields, replace=True, block=block, system_metadata_key=system_metadata_key,
                                         url=self.signed("editMetadata"))
