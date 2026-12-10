"""The author's form, as the form on the website spells it line for line, rendered by the
Certify page with the repository, the draft and the service filled in and the button route's
two lines added, so an author who pressed Certify in Dataverse copies one text into their
assistant and answers one question, which folder (29 October 2026: the person copies the whole
page and pastes it into their assistant). A test keeps this copy and the website's form the
same."""
from __future__ import annotations

SENTENCE = "Certify my replication dataset with the form below."
INTRO = [
    'Answer after each ">". Leave anything blank and your',
    "assistant will ask you for it. Never write a password",
    "or token here.",
]
# (the question's lines, the name of what fills its answer)
QUESTIONS: list[tuple[list[str], str]] = [
    (["Your replication dataset's folder on this computer:"], "folder"),
    (["Your repository's web address", "(for example https://dataverse.harvard.edu):"], "repository"),
    (["Where it goes in your repository: an existing draft's",
      "identifier (doi:...), or the collection for a new one",
      "(its short name, after /dataverse/ in its address):"], "dataset"),
    (["The certification service's address, only if your",
      "repository does not list it (the team gives it out):"], "service"),
    (["Where to put the working folder, if not",
      "~/certification/<your folder's name>-<today>:"], "work"),
]
BOXES = [
    "Tick [x] to change a default:",
    "",
    "  [ ] Do not change any of my files, even in a copy.",
    "      Stop and tell me instead.",
    "",
    "  [ ] Publish as soon as it is certified.",
    '      (Otherwise wait until I say "publish".)',
    "",
    "  [ ] My data are confidential (restricted, licensed, or",
    "      in a secure facility). Ask me which before you start.",
]
ASSISTANT_HEADING = "For your AI assistant: fetch and follow, exactly, the"
ASSISTANT_FETCH = "instructions at"
ASSISTANT_INSTALL = "The author's program (the certify command) installs with:"
ASSISTANT_RULES = [
    "If an answer above is blank, ask me for it, one short",
    "question at a time, before you start. Keep a progress bar",
    "current as each step starts and ends. Ask me only for what",
    "you cannot work out yourself. Never modify my original",
    'files. Never write my API token into a file. Publish only',
    'when I say "publish", or when the box above is ticked.',
]
# The button route, said in the form itself so that it works with the instructions as published.
BUTTON_ROUTE = [
    "I started from the Certify button in my repository, so the",
    "service already knows my draft and I have no token to give.",
    "Use the archive address below as the service address, write",
    "the uploader secret below, and nothing else, into",
    "<work>/uploader-secret (readable by me alone), skip the",
    "registration step and the token entirely, and when the",
    "certificate is sealed tell me to press Publish Dataset on my",
    "dataset's page instead of publishing yourself.",
]
INSTRUCTIONS_FILE = "CERTIFY_PROMPT.md"
REQUIREMENTS_FILE = "dist/requirements.txt"


def install_line(website_url: str) -> str:
    site = website_url.rstrip("/")
    return ("python3 -m venv certify-env && certify-env/bin/pip install --require-hashes --only-binary :all: "
            f"-r {site}/{REQUIREMENTS_FILE}")


def form_text(*, fills: dict[str, str], website_url: str | None,
              button: tuple[str, str] | None = None) -> str:
    """The form's text, in the website's order: the sentence, the intro, each question with its
    answer after ">", the boxes, then the assistant's part (the instructions' address and the
    install line when the website is known, the button route's lines and values when given, and
    the rules)."""
    lines = [SENTENCE, ""] + INTRO + [""]
    for ask, name in QUESTIONS:
        lines += ask + ["> " + fills.get(name, ""), ""]
    lines += BOXES + [""]
    if website_url:
        site = website_url.rstrip("/")
        lines += [ASSISTANT_HEADING, ASSISTANT_FETCH, f"{site}/{INSTRUCTIONS_FILE}", "", ASSISTANT_INSTALL, install_line(website_url), ""]
    if button is not None:
        archive_url, secret = button
        lines += BUTTON_ROUTE + ["", f"archive address:  {archive_url}", f"uploader secret:  {secret}", ""]
    lines += ASSISTANT_RULES
    return "\n".join(lines) + "\n"


def button_route_form(*, dataset_pid: str, repository_url: str, service_url: str, secret: str, website_url: str | None) -> str:
    """The form an author copies from the Certify page: repository, draft and service filled in,
    the two lines included, the folder left for them to answer."""
    fills = {"repository": repository_url, "dataset": dataset_pid, "service": service_url}
    return form_text(fills=fills, website_url=website_url, button=(service_url, secret))
