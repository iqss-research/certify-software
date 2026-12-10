"""Registration (the agent's instructions, Step 3): the author binds their repository account and
one draft replication dataset to the uploader secret the other commands present, by sending the
repository service's registration body with the account's API token. The author gives the token
in the chat, once; the agent pipes it into this command (never into a file or the command line),
which sends it to the service over https alone. A service with an account of its own uses the
token once, to create or open the draft and to make its own account a curator of it, and forgets
it; the author then recreates the token, and the pasted copy is dead. The body the agent writes
names no token: the program adds the token field itself when it sends the body (2026-10-18; an
agent's own safety rules refused to write a file with a token field, even a placeholder); a body
may still carry the placeholder `<TOKEN>` in a field of its own naming, where the token then
goes. The answer's uploader secret goes to a new file of its own, readable by the author alone;
the rest of the answer is printed, and saved where `--answer` says, for the agent to read.
"""

from __future__ import annotations

import getpass
import json
import os
import sys
from collections.abc import Callable, Iterable, Mapping
from pathlib import Path
from typing import Any

from .client import ArchiveClient

TOKEN_PLACEHOLDER = "<TOKEN>"
TOKEN_FIELD = "dataverse_token"          # the repository service's name for the account token, added to a body that names no place for it
SECRET_FIELD = "uploader_secret"
TOKEN_PROMPT = "Paste your repository API token (what you type stays hidden): "


class RegistrationError(Exception):
    """A registration that could not be made as asked: the body, the prompt, or the files."""


def register(service: str, body_path: Path, secret_file: Path, answer_file: Path | None = None,
             token_prompt: Callable[[], str] | None = None) -> dict[str, Any]:
    """The whole registration, in order: the address checked, the body read, the secret's file
    found free, the token asked, the service answered, the secret filed, the rest of the answer
    saved. Returns the answer without the secret."""
    client = ArchiveClient(service)                     # https alone: the token travels nowhere else
    body = read_body(body_path)
    if _holds_a_secret(secret_file):
        raise RegistrationError(f"{secret_file} already holds a secret; name another file, or move that one away first")
    token = (token_prompt or ask_token)()
    answer = client.register(filled(body, token))
    if SECRET_FIELD not in answer:
        raise RegistrationError(f"the answer from {client.url} carries no {SECRET_FIELD}; is that the certification service's address?")
    write_secret(secret_file, str(answer.pop(SECRET_FIELD)))
    if answer_file is not None:
        answer_file.write_text(json.dumps(answer, indent=2) + "\n", encoding="utf-8")
    return answer


def read_body(path: Path) -> dict[str, Any]:
    """The registration body the agent wrote: a JSON object, without the token (the program adds
    it), or with `<TOKEN>` in the field where the token goes."""
    try:
        body = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise RegistrationError(f"the registration body {path} is not readable JSON: {exc}") from exc
    if not isinstance(body, dict):
        raise RegistrationError(f"the registration body {path} must be a JSON object")
    if _holds_a_token_value(body):
        raise RegistrationError(f"the registration body {path} holds a value in its {TOKEN_FIELD} field: the token is never written into a file; "
                                f"leave the field out (or put the placeholder {TOKEN_PLACEHOLDER!r} there) and pipe the token in")
    return body


def _holds_a_token_value(body: Mapping[str, Any]) -> bool:
    value = body.get(TOKEN_FIELD)
    return isinstance(value, str) and value not in ("", TOKEN_PLACEHOLDER)


def token_fields(body: Mapping[str, Any]) -> list[str]:
    return [name for name, value in body.items() if value == TOKEN_PLACEHOLDER]


def filled(body: Mapping[str, Any], token: str) -> dict[str, Any]:
    """The body as sent: the token in place of each placeholder, or in the token field when the body names no place."""
    if not token_fields(body):
        return {**{name: value for name, value in body.items() if name != TOKEN_FIELD}, TOKEN_FIELD: token}
    return {name: (token if value == TOKEN_PLACEHOLDER else value) for name, value in body.items()}


def ask_token(prompt: str = TOKEN_PROMPT) -> str:
    """The token: read from standard input, where the agent pipes it (`printf '%s' "$TOKEN" |
    certify register ...`), or typed at a hidden prompt when a keyboard is attached."""
    token = getpass.getpass(prompt).strip() if sys.stdin.isatty() else sys.stdin.readline().strip()
    if not token:
        raise RegistrationError("no token was given: pipe it into this command, or type it at a terminal; nothing was sent")
    return token


def write_secret(path: Path, secret: str) -> None:
    """The uploader secret to a file of its own, readable by the author alone."""
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        handle.write(secret + "\n")


def _holds_a_secret(path: Path) -> bool:
    return path.exists() and path.stat().st_size > 0


def describe(answer: Mapping[str, Any], secret_file: Path) -> Iterable[str]:
    """The answer in plain sentences, the secret left out."""
    yield f"Registered. The uploader secret is in {secret_file} (not shown); the other certify commands read it from there."
    if answer.get("dataset_pid"):
        where = f" at {answer['dataset_url']}" if answer.get("dataset_url") else ""
        yield f"The draft replication dataset is {answer['dataset_pid']}{' (newly created)' if answer.get('dataset_created') else ''}{where}."
    if answer.get("archive_url"):
        yield f"The archive's address is {answer['archive_url']}: the --archive of every certify command from here."
    if answer.get("pseudonym"):
        yield f"The archive knows you only as {answer['pseudonym']}."
    if answer.get("token_advice"):
        yield f"{str(answer['token_advice'])[:1].upper()}{str(answer['token_advice'])[1:]}."
    if answer.get("notices"):
        yield f"{str(answer['notices'])[:1].upper()}{str(answer['notices'])[1:]}."
