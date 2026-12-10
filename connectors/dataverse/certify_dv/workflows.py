"""What Dataverse is told to call, and how its paused workflow steps are answered.

Two workflows, each one remote step ("http/sr") that Dataverse pauses on until the service
answers on Dataverse's workflow endpoint:

* the gate, run before a version publishes (PrePublishDataset): "OK ..." lets the version out,
  "FAIL: ..." blocks it (paper Appendix B: publish only if D names this version's H(P*));
* the publication notice, run after a version publishes (PostPublishDataset): the service
  appends the archive's publication line for the sealed certificate.

Plus the external tool manifest for the Certify button on a draft's page.
"""
from __future__ import annotations

import json
import threading
import time
from collections.abc import Callable
from typing import Any

from .dataverse import DataverseClient, DataverseError

GATE_TRIGGER = "PrePublishDataset"
PUBLICATION_TRIGGER = "PostPublishDataset"

Verdict = Callable[[], tuple[bool, str]]
Log = Callable[..., None]


def _step_body() -> str:
    return json.dumps({
        "invocationId": "${invocationId}",
        "datasetId": "${dataset.id}",
        "globalId": "${dataset.globalId}",
        "displayName": "${dataset.displayName}",
        "majorVersion": "${majorVersion}",
        "minorVersion": "${minorVersion}",
        "releaseStatus": "${releaseStatus}",
    })


def _remote_step(url: str, rollback_url: str | None = None) -> dict[str, Any]:
    parameters: dict[str, Any] = {"url": url, "method": "POST", "contentType": "application/json", "body": _step_body(),
                                  "expectedResponse": "OK.*"}
    if rollback_url:
        parameters.update({"rollbackUrl": rollback_url, "rollbackMethod": "POST", "rollbackContentType": "application/json",
                           "rollbackBody": _step_body()})
    return {"provider": ":internal", "stepType": "http/sr", "parameters": parameters}


def gate_workflow(service_url: str) -> dict[str, Any]:
    """The pre-publish workflow that asks this service before a version publishes."""
    return {"name": "Replication certificate gate", "steps": [_remote_step(f"{service_url}/gate", f"{service_url}/gate/rollback")]}


def publication_workflow(service_url: str) -> dict[str, Any]:
    """The post-publish workflow that tells this service a version was published."""
    return {"name": "Replication certificate publication line", "steps": [_remote_step(f"{service_url}/published")]}


def tool_manifest(public_url: str) -> dict[str, Any]:
    """The external-tool manifest an administrator registers with Dataverse."""
    return {
        "displayName": "Certify",
        "description": "Replication certification: deposit the packed replication files, receive the receipt and seed, "
                       "run once, submit the certificate. Opens the certification page for this dataset.",
        "toolName": "certify",
        "scope": "dataset",
        "types": ["configure"],
        "toolUrl": f"{public_url}/tool",
        "httpMethod": "GET",
        "toolParameters": {
            "queryParameters": [
                {"datasetPid": "{datasetPid}"},
                {"datasetId": "{datasetId}"},
                {"siteUrl": "{siteUrl}"},
                {"locale": "{localeCode}"},
            ]
        },
        "allowedApiCalls": [
            {"name": "getDataset", "httpMethod": "GET", "urlTemplate": "/api/v1/datasets/{datasetId}", "timeOut": 1440},
            {"name": "listDraftFiles", "httpMethod": "GET", "urlTemplate": "/api/v1/datasets/{datasetId}/versions/:draft/files", "timeOut": 1440},
            {"name": "addFile", "httpMethod": "POST", "urlTemplate": "/api/v1/datasets/{datasetId}/add", "timeOut": 1440},
            {"name": "editMetadata", "httpMethod": "PUT", "urlTemplate": "/api/v1/datasets/{datasetId}/editMetadata?replace=true", "timeOut": 1440},
        ],
    }


class WorkflowAnswers:
    """Answer a paused workflow step from a thread of its own: Dataverse must first record that
    it is waiting, so the verdict is computed after a short delay and delivered with retries."""

    def __init__(self, dv: DataverseClient, log: Log, *, delay_seconds: float, retries: int) -> None:
        self.dv = dv
        self.log = log
        self.delay_seconds = delay_seconds
        self.retries = retries

    def answer_later(self, kind: str, invocation: str, dataset_pid: str, verdict: Verdict) -> None:
        threading.Thread(target=self._answer, args=(kind, invocation, dataset_pid, verdict), daemon=True,
                         name=f"{kind}-{invocation}").start()

    def _answer(self, kind: str, invocation: str, dataset_pid: str, verdict: Verdict) -> None:
        time.sleep(self.delay_seconds)
        try:
            ok, message = verdict()
        except Exception as exc:  # noqa: BLE001 -- any failure is a verdict, never a lost answer
            ok, message = False, f"the certification service hit an error: {type(exc).__name__}: {exc}"
        text = ("OK " if ok else "FAIL: ") + " ".join(str(message).split())
        self.log(f"{kind}_verdict", dataset_pid=dataset_pid, invocation=invocation, ok=ok, message=message)
        delay = 1.0
        for attempt in range(1, self.retries + 1):
            try:
                self.dv.resume_workflow(invocation, text)
                self.log(f"{kind}_answered", dataset_pid=dataset_pid, invocation=invocation, attempt=attempt)
                return
            except DataverseError as exc:
                self.log(f"{kind}_answer_failed", dataset_pid=dataset_pid, invocation=invocation, attempt=attempt, error=str(exc))
                time.sleep(delay)
                delay = min(delay * 2, 30)
