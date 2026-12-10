"""The reader's report: ten findings, each made of parts in one of three states (paper 4.1), and,
when the reader asked for it, the re-execution section (paper S4.2).

A finding ends in exactly one of passed, failed or unevaluated; a finding with several parts
takes the worst state among them (failed over unevaluated over passed), and every part
carries a reason in plain words. A re-executed step ends in one of four states, worst last:
replicated, re-executed against the disclosure, unevaluated, failed; the section takes the worst
among its steps, and a failed step fails the check.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Final, Literal

State = Literal["passed", "failed", "unevaluated"]
PASSED: Final = "passed"
FAILED: Final = "failed"
UNEVALUATED: Final = "unevaluated"
STATES: tuple[State, ...] = (PASSED, FAILED, UNEVALUATED)
_RANK: dict[State, int] = {PASSED: 0, UNEVALUATED: 1, FAILED: 2}

# the re-execution states (DRAFT spellings for the schema; docs/design/reexecution-check-v1.md section 4)
REPLICATED: Final = "replicated"
AGAINST_DISCLOSURE: Final = "against_disclosure"
STEP_STATES: tuple[str, ...] = (REPLICATED, AGAINST_DISCLOSURE, UNEVALUATED, FAILED)     # best to worst
_STEP_RANK = {state: i for i, state in enumerate(STEP_STATES)}
_STEP_WORDS = {REPLICATED: "replicated", AGAINST_DISCLOSURE: "re-executed against the disclosure", UNEVALUATED: "not evaluated", FAILED: "FAILED"}

FINDING_TITLES = {
    1: "The deposited files match the certificate's fingerprints",
    2: "The run's step list is intact and every step saw the seed",
    3: "The outputs match the certificate",
    4: "The captured estimates rebuild exactly",
    5: "The tier, the audit, the process observations and the exception mark",
    6: "The receipt: nonce, seed, signature, and the deposit it names",
    7: "The witness: the archive's signature over this certificate",
    8: "The public time mark on the certificate's bytes",
    9: "The dates cohere with the public record",
    10: "The archive's ledger holds this certificate",
}

_FINDING_WORDS: dict[State, str] = {PASSED: "passed", FAILED: "FAILED", UNEVALUATED: "not evaluated"}
_PART_WORDS: dict[State, str] = {PASSED: "ok", FAILED: "FAILED", UNEVALUATED: "not evaluated"}


@dataclass
class Part:
    code: str
    title: str
    state: State
    detail: str = ""


@dataclass
class Finding:
    number: int
    parts: list[Part] = field(default_factory=list)

    @property
    def title(self) -> str:
        return FINDING_TITLES[self.number]

    @property
    def state(self) -> State:
        if not self.parts:
            return UNEVALUATED
        return max((p.state for p in self.parts), key=lambda s: _RANK[s])

    def count(self, state: State) -> int:
        return sum(1 for p in self.parts if p.state == state)

    def passed(self, code: str, title: str, detail: str = "") -> None:
        self.parts.append(Part(code, title, PASSED, detail))

    def failed(self, code: str, title: str, detail: str = "") -> None:
        self.parts.append(Part(code, title, FAILED, detail))

    def unevaluated(self, code: str, title: str, detail: str = "") -> None:
        self.parts.append(Part(code, title, UNEVALUATED, detail))

    def check(self, condition: bool, code: str, title: str, ok: str = "", bad: str = "") -> bool:
        if condition:
            self.passed(code, title, ok)
        else:
            self.failed(code, title, bad)
        return condition


def worst_step_state(states: list[str]) -> str:
    return max(states, key=lambda state: _STEP_RANK[state]) if states else REPLICATED


@dataclass
class Judgement:
    """One thing a re-run of a step was judged on: an output, the records, the write-set, the step itself."""
    subject: str
    state: str
    reason: str = ""        # a reason code when the state is not replicated
    detail: str = ""


@dataclass
class StepResult:
    index: int
    script: str
    judgements: list[Judgement] = field(default_factory=list)
    duration_ms: int | None = None      # the re-run's
    closure_seed: list[Judgement] = field(default_factory=list)     # the re-run under s0 against the closure report, when asked for

    @property
    def state(self) -> str:
        return worst_step_state([j.state for j in self.judgements + self.closure_seed])

    @property
    def worst(self) -> Judgement | None:
        everything = self.judgements + self.closure_seed
        return max(everything, key=lambda j: _STEP_RANK[j.state]) if everything else None

    def to_dict(self) -> dict[str, Any]:
        worst = self.worst
        return {"index": self.index, "script": self.script, "state": self.state, "reason": worst.reason if worst else "",
                "duration_ms": self.duration_ms,
                "judgements": [_judgement_dict(j) for j in self.judgements],
                "closure_seed": [_judgement_dict(j) for j in self.closure_seed]}


def _judgement_dict(j: Judgement) -> dict[str, Any]:
    return {"subject": j.subject, "state": j.state, "reason": j.reason, "detail": j.detail}


@dataclass
class ReexecutionSection:
    """Part 2 of the check: k steps drawn from the n_c replayable ones (of n), each re-run and judged."""
    k: int
    n_c: int
    n: int
    drawn: list[int] = field(default_factory=list)
    steps: list[StepResult] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    @property
    def state(self) -> str:
        if not self.steps:
            return UNEVALUATED
        return worst_step_state([step.state for step in self.steps])

    def to_dict(self) -> dict[str, Any]:
        return {"k": self.k, "n_c": self.n_c, "n": self.n, "drawn": list(self.drawn), "state": self.state,
                "steps": [step.to_dict() for step in self.steps], "notes": list(self.notes)}


@dataclass
class Report:
    findings: list[Finding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    reexecution: ReexecutionSection | None = None      # present only when the reader asked for k > 0

    def finding(self, number: int) -> Finding:
        for f in self.findings:
            if f.number == number:
                return f
        raise KeyError(number)

    def part(self, code: str) -> Part:
        for f in self.findings:
            for p in f.parts:
                if p.code == code:
                    return p
        raise KeyError(code)

    @property
    def failed(self) -> bool:
        return any(f.state == FAILED for f in self.findings) or (self.reexecution is not None and self.reexecution.state == FAILED)

    def count(self, state: State) -> int:
        return sum(1 for f in self.findings if f.state == state)

    def part_count(self, state: State) -> int:
        return sum(f.count(state) for f in self.findings)

    def to_dict(self) -> dict[str, Any]:
        return {
            "result": "failed" if self.failed else "no finding failed",
            "counts": {s: self.count(s) for s in STATES},
            "part_counts": {s: self.part_count(s) for s in STATES},
            "notes": list(self.notes),
            "reexecution": self.reexecution.to_dict() if self.reexecution is not None else None,
            "findings": [
                {
                    "number": f.number,
                    "title": f.title,
                    "state": f.state,
                    "parts": [{"code": p.code, "title": p.title, "state": p.state, "detail": p.detail} for p in f.parts],
                }
                for f in self.findings
            ],
        }


def render(report: Report, *, verbose: bool = False) -> str:
    """The report in plain words. Failed and unevaluated parts are always listed; passed parts
    only when verbose."""
    lines: list[str] = [f"Note: {note}" for note in report.notes]
    if report.notes:
        lines.append("")
    for f in report.findings:
        lines.append(_finding_line(f))
        lines.extend(_part_line(p) for p in f.parts if verbose or p.state != PASSED)
    if report.reexecution is not None:
        lines.append("")
        lines.extend(_reexecution_lines(report.reexecution, verbose))
    lines.append("")
    lines.extend(_summary_lines(report))
    return "\n".join(lines)


def _reexecution_lines(section: ReexecutionSection, verbose: bool) -> list[str]:
    lines = [f"Re-execution (paper S4.2): {len(section.drawn)} of {section.n_c} replayable steps drawn, {section.n} in all: "
             f"{_STEP_WORDS[section.state]}"]
    for step in section.steps:
        worst = step.worst
        words = _STEP_WORDS[step.state] + (f" ({worst.reason})" if worst is not None and worst.reason else "")
        duration = f", {step.duration_ms // 1000} s" if step.duration_ms is not None else ""
        detail = f". {worst.detail}" if worst is not None and worst.detail and step.state != REPLICATED else ""
        lines.append(f"      step {step.index} ({step.script}): {words}{duration}{detail}")
        if verbose:
            lines.extend(f"          {j.subject}: {_STEP_WORDS[j.state]}" + (f". {j.detail}" if j.detail else "") for j in step.judgements)
        if step.closure_seed:
            s0_state = worst_step_state([j.state for j in step.closure_seed])
            s0_worst = max(step.closure_seed, key=lambda j: _STEP_RANK[j.state])
            s0_words = _STEP_WORDS[s0_state] + (f" ({s0_worst.reason})" if s0_worst.reason else "")
            s0_detail = f". {s0_worst.detail}" if s0_worst.detail and s0_state != REPLICATED else ""
            lines.append(f"          under the closure seed, against the closure report: {s0_words}{s0_detail}")
    lines.extend(f"      {note}" for note in section.notes)
    return lines


def _finding_line(f: Finding) -> str:
    summary = ""
    if f.state != PASSED:
        pieces = [f"{f.count(PASSED)} of {len(f.parts)} parts passed"]
        if f.count(FAILED):
            pieces.append(f"{f.count(FAILED)} failed")
        if f.count(UNEVALUATED):
            pieces.append(f"{f.count(UNEVALUATED)} not evaluated")
        summary = " (" + ", ".join(pieces) + ")"
    return f"{f.number:>2}. {f.title}: {_FINDING_WORDS[f.state]}{summary}"


def _part_line(p: Part) -> str:
    text = f"      [{p.code}] {p.title}: {_PART_WORDS[p.state]}"
    if p.detail:
        text += f". {p.detail}"
    return text


def _summary_lines(report: Report) -> list[str]:
    lines = [
        "Result: FAILED." if report.failed else "Result: no finding failed.",
        f"Findings: {report.count(PASSED)} passed in full, {report.count(UNEVALUATED)} with parts that could not be "
        f"evaluated offline, {report.count(FAILED)} failed.",
        f"Parts: {report.part_count(PASSED)} passed, {report.part_count(UNEVALUATED)} not evaluated, "
        f"{report.part_count(FAILED)} failed.",
    ]
    if report.reexecution is not None:
        section = report.reexecution
        lines.append(f"Re-execution: {len(section.steps)} steps run, {sum(1 for s in section.steps if s.state == REPLICATED)} replicated; "
                     f"the section is {_STEP_WORDS[section.state]}.")
    return lines
