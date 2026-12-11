"""The two HTML pages the service shows: the index, and the Certify page Dataverse opens from a
draft's page (the external tool)."""
from __future__ import annotations

import html
import json
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from certify_shared.notices import Contacts

CHECKLIST = (
    ("Closed", "done on your own computer, before deposit (certify close)"),
    ("Deposited", "the archive holds the packed file and signed the receipt (certify deposit)"),
    ("Seed issued", "the seed arrived with the receipt"),
    ("Run complete", "the recorded run finished on your computer (certify run)"),
    ("Sealed", "the archive checked the certificate and signed the witness (certify submit)"),
    ("Fields written", "the Replication Certificate fields are on the draft"),
    ("Ready to publish", "publishing checks the file against the certificate"),
    ("Published", "the version is released and the archive's publication line recorded (certify publish)"),
)


def index_page(version: str) -> str:
    return page_html("certify-dv", (
        f"<h1>certify-dv {html.escape(version)}</h1>"
        "<p>The Dataverse side of the replication-certificate archive.</p><ul>"
        "<li><a href='/health'>/health</a></li>"
        "<li><a href='/manifest.json'>/manifest.json</a> (the Certify tool's manifest)</li>"
        "<li><a href='/workflow.json'>/workflow.json</a> (the pre-publish gate), "
        "<a href='/publication-workflow.json'>/publication-workflow.json</a> (the post-publish notice)</li>"
        "<li><a href='/rootkey'>/rootkey</a>, <a href='/pubkey'>/pubkey</a>, <a href='/keylog'>/keylog</a>, <a href='/heads'>/heads</a>, "
        "<a href='/snapshot'>/snapshot</a>, <a href='/headers'>/headers</a> (the archive's public reads; the last is the stored chain "
        "of Bitcoin block headers)</li></ul>"))


def tool_page(*, dataset_pid: str, status: dict[str, Any] | None, archive_url: str, made: dict[str, Any] | None,
              problem: str | None, contacts: "Contacts | None" = None, form: str | None = None) -> str:
    parts = [f"<h1>Certify</h1><p>Replication dataset <code>{html.escape(dataset_pid)}</code></p>"]
    if not dataset_pid:
        parts.append("<p>This page is opened from a draft replication dataset's page in Dataverse.</p>")
        if problem:
            parts.append(f"<p class='warn'>Could not read Dataverse's permission grant: {html.escape(problem)}</p>")
        return page_html("Certify", "".join(parts))
    if made is not None:
        parts.append("<h2>Ready for your assistant</h2>"
                     "<p>Dataverse gave this page permission to add files and certificate fields to this draft for a "
                     "limited time. Copy everything in the box and paste it into your AI assistant's conversation. "
                     "It will ask you one thing, which folder holds your replication files.</p>")
        if form:
            parts.append("<p><button type='button' onclick=\"navigator.clipboard.writeText(document.getElementById('form').value)"
                         ".then(function(){document.getElementById('copied').textContent='Copied. Now paste it into your assistant.';})\">"
                         "Copy the form</button> <span id='copied' class='note'></span></p>"
                         f"<textarea id='form' readonly rows='{form.count(chr(10)) + 2}' "
                         "style='width:100%;max-width:60rem;font-family:ui-monospace,Menlo,Consolas,monospace;font-size:0.9rem'>"
                         f"{html.escape(form)}</textarea>")
        parts.append("<p class='note'>The two values the form carries, for the author's program by hand "
                     "(<code>--archive</code> and <code>--secret-file</code> on <code>certify deposit</code> and "
                     f"<code>certify submit</code>):</p><pre>archive address:  {html.escape(archive_url)}\n"
                     f"uploader secret:  {html.escape(made['uploader_secret'])}</pre>"
                     "<p class='note'>The secret works for this dataset only; keep it to yourself.</p>")
    if problem:
        parts.append(f"<p class='warn'>Could not read Dataverse's permission grant: {html.escape(problem)}</p>")
    deposits = (status or {}).get("deposits") or []
    latest = deposits[-1] if deposits else None
    sealed = bool(latest and latest["state"] in ("sealed", "confirmed"))
    done = {
        "Closed": bool(latest),                     # a deposit carries the closure report: closing came first
        "Deposited": bool(latest), "Seed issued": bool(latest),
        "Run complete": bool(latest and latest["certificate_hash"]), "Sealed": sealed,
        "Fields written": bool(latest and latest["metadata_written"]),
        "Ready to publish": bool(sealed and latest["metadata_written"]),
        "Published": bool(latest and latest.get("published_version")),
    }
    parts.append("<h2>Checklist</h2><ol id='checklist'>")
    for name, note in CHECKLIST:
        mark = "&#10003;" if done.get(name) else "&#9675;"
        parts.append(f"<li>{mark} <b>{name}</b> <span class='note'>{html.escape(note)}</span></li>")
    parts.append("</ol>")
    parts.append(_refreshing_checklist(dataset_pid))
    if deposits:
        parts.append("<h2>Deposits</h2><table><tr><th>Receipt</th><th>Packed file SHA-256</th><th>Receipt line</th>"
                     "<th>Certificate</th><th>State</th><th>Fields written</th><th>Published</th><th>Files shown</th></tr>")
        for d in deposits:
            cells = ((d["receipt_hash"] or "")[:16] + "…", (d["package_hash"] or "")[:16] + "…", d["receipt_line"],
                     (d["certificate_hash"] or "")[:16] + ("…" if d["certificate_hash"] else ""), d["state"] or "",
                     "yes" if d["metadata_written"] else "no",
                     f"version {d['published_version']}, line {d['publication_line']}" if d.get("published_version") else "not yet",
                     d.get("files_shown", 0))
            parts.append("<tr>" + "".join(f"<td>{html.escape(str(v) if v is not None else '')}</td>" for v in cells) + "</tr>")
        parts.append("</table>")
        if latest and latest.get("reissued_from") and not latest.get("certificate_hash"):
            parts.append(f"<p class='warn'>{html.escape(reissue_words(latest.get('reissue_cause')))}</p>")
        if latest and latest.get("metadata_error"):
            parts.append(f"<p class='warn'>The last write of the fields failed: {html.escape(str(latest['metadata_error']))}</p>")
            if "signed url" in str(latest["metadata_error"]).lower():
                parts.append("<p class='warn'>The permission Dataverse gave this page has run out or was tied to an API token that was "
                             "recreated. Press <b>Certify</b> on the dataset's page again to renew it; the service then writes the "
                             "fields on its next pass, within five minutes.</p>")
    disclosed = (status or {}).get("disclosure")
    if disclosed:
        parts.append("<h2>What varied between the two practice runs</h2><p class='note'>This certificate is at tier T2: the author "
                     "disclosed the outputs on which the two practice runs disagreed. A reader re-executing a step sees a fresh measurement "
                     "beside these (paper, Section 2.2).</p><table><tr><th>Output</th><th>Tier</th><th>Largest relative gap</th>"
                     "<th>Largest reported gap</th><th>Hashes of the two runs</th></tr>")
        for row in disclosed:
            hashes = " / ".join((h or "")[:12] + "…" for h in row.get("raw_hashes") or []) or ""
            gap = lambda v: "" if v is None else f"{v:.3g}"   # noqa: E731
            cells = (row["path"], row["tier"], gap(row.get("relative_gap")), gap(row.get("reported_gap")), hashes)
            cls = " class='warn'" if row["tier"] == "T2" else ""
            parts.append(f"<tr{cls}>" + "".join(f"<td>{html.escape(str(v))}</td>" for v in cells) + "</tr>")
        parts.append("</table>")
    counters = (status or {}).get("counters")
    if counters:
        parts.append("<h2>The record</h2><p class='note'>Counts from the archive's ledger for this uploader, to be read against the "
                     "author's total, never as a verdict (paper, Appendix S8).</p><ul>")
        for label, key in (("Deposits naming the same predecessor", "deposits_with_this_predecessor"),
                           ("Receipts never followed by a witness", "receipts_without_witness"),
                           ("Receipts the archive superseded for cause", "receipts_superseded_for_cause"),
                           ("Witnessed certificates never followed by a publication", "witnessed_without_publication"),
                           ("Receipts of any uploader sharing these bytes or a group of them", "receipts_sharing_bytes_or_a_group")):
            parts.append(f"<li>{label}: {html.escape(str(counters.get(key)))}</li>")
        if counters.get("days_since_predecessor") is not None:
            parts.append(f"<li>Days since the predecessor deposit: {html.escape(str(counters['days_since_predecessor']))}</li>")
        parts.append("</ul>")
    citation = (status or {}).get("citation")
    if citation:
        parts.append("<h2>Cite it</h2><p>In your paper's references:</p>"
                     f"<pre>{html.escape(citation['citation'])}</pre>"
                     f"<p>In the text or the acknowledgments footnote: {html.escape(citation['sentence'])}</p>"
                     f"<p class='note'>{html.escape(citation['advice'])}</p>")
    gate = (status or {}).get("gate")
    if gate:
        verdict = "let the version through" if gate["ok"] else "refused to let the version publish"
        parts.append(f"<h2>Publishing</h2><p class='{'note' if gate['ok'] else 'warn'}'>The last publish check {verdict}: "
                     f"{html.escape(str(gate['message']))}</p>")
    if contacts is not None and (contacts.software or contacts.repository or contacts.website):
        parts.append("<h2>Questions</h2><ul>")
        for what, where in (("Certification, this page or the software", contacts.software),
                            ("Your replication dataset, your account or publishing", contacts.repository),
                            ("How certification works", contacts.website)):
            if where:
                parts.append(f"<li>{what}: {html.escape(where)}</li>")
        parts.append("</ul>")
    return page_html("Certify", "".join(parts))


def reissue_words(cause: str | None) -> str:
    """What the author reads on the page when the archive reissued the receipt and the run must be
    made again: at the attestation deadline the archive started over (the default since 11 December
    2026; nothing on the author's side caused it), or the time mark confirmed outside the window."""
    if cause == "deadline":
        why = ("The archive started over on this deposit: twelve hours after its receipt was issued, no Bitcoin block had "
               "recorded the receipt's public time mark, so the archive set that receipt aside and issued a replacement with "
               "a new seed. Nothing you did caused this; the public timestamp service was slow.")
    else:
        why = ("The archive reissued this deposit's receipt: the public time mark on the earlier receipt confirmed too late "
               "to sit inside the protocol's window, so a replacement with a new seed was issued.")
    return (f"{why} The certified run has to be made again under the new seed: run certify deposit again with the same "
            "files (the archive returns the replacement receipt), then certify run and certify submit, as before.")


def _refreshing_checklist(dataset_pid: str) -> str:
    """The checklist ticks itself from the service's progress record, every half minute, for as long
    as the tab stays open (2 November 2026: the page showed nothing done an hour after the
    deposit, because it is drawn once, when Dataverse opens it; the permission Dataverse attaches then
    lasts five minutes, the progress record has no such limit). The same rules as `done` above, in the
    browser; the rest of the page stays as it was when it opened."""
    return ("<p class='note' id='progress-note'>This list refreshes itself every half minute from the service's record; "
            "the rest of the page is as it was when it opened.</p>"
            "<script>(function () {"
            f"var pid = {json.dumps(dataset_pid).replace('<', '\\u003c')};"
            "function render(status) {"
            "  var deposits = (status && status.deposits) || [];"
            "  var latest = deposits.length ? deposits[deposits.length - 1] : null;"
            "  var sealed = !!(latest && (latest.state === 'sealed' || latest.state === 'confirmed'));"
            "  var done = {'Closed': !!latest, 'Deposited': !!latest, 'Seed issued': !!latest,"
            "              'Run complete': !!(latest && latest.certificate_hash), 'Sealed': sealed,"
            "              'Fields written': !!(latest && latest.metadata_written),"
            "              'Ready to publish': !!(sealed && latest.metadata_written),"
            "              'Published': !!(latest && latest.published_version)};"
            "  document.querySelectorAll('#checklist li').forEach(function (li) {"
            "    var name = li.querySelector('b').textContent;"
            "    li.firstChild.textContent = (done[name] ? '\u2713' : '\u25CB') + ' ';"
            "  });"
            "  var words = 'Updated ' + new Date().toLocaleTimeString() + '; this list refreshes itself every half minute. ';"
            "  if (done['Published']) { words += 'The version is published and the archive recorded it.'; }"
            "  else if (done['Ready to publish']) { words += 'The certificate is sealed: press Publish Dataset on the dataset page in Dataverse.'; }"
            "  else if (latest && latest.reissued_from && !latest.certificate_hash) { words += (latest.reissue_cause === 'deadline'"
            "    ? 'The archive started over: no Bitcoin block recorded the receipt within twelve hours, which nothing on your side caused. '"
            "    : 'The archive reissued the receipt: its time mark confirmed outside the window. ')"
            "    + 'Run certify deposit again with the same files, then certify run and certify submit; the paragraph under the table says more.'; }"
            "  else if (latest && latest.state === 'submitted') { words += 'The archive is waiting for the public timestamp before it seals, usually one to three hours.'; }"
            "  else if (latest && (latest.state === 'refused' || latest.state === 'failed')) { words += 'The archive refused or failed this certificate; the Deposits table says why.'; }"
            "  document.getElementById('progress-note').textContent = words;"
            "}"
            "function tick() { fetch('/status/' + encodeURI(pid), {cache: 'no-store'}).then(function (r) { return r.json(); }).then(render).catch(function () {}); }"
            "setInterval(tick, 30000); tick();"
            "})();</script>")


def page_html(title: str, body: str) -> str:
    return (
        "<!doctype html><html><head><meta charset='utf-8'><title>" + html.escape(title) + "</title>"
        "<style>body{font-family:system-ui,sans-serif;max-width:52rem;margin:2rem auto;padding:0 1rem;color:#222}"
        "code,pre{background:#f4f4f4;padding:.2rem .4rem;border-radius:4px}pre{padding:.8rem}"
        "table{border-collapse:collapse}td,th{border:1px solid #ccc;padding:.3rem .6rem;text-align:left}"
        ".note{color:#666}.warn{color:#a00}</style></head><body>" + body + "</body></html>"
    )
