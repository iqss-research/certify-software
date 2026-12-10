STATUS: DRAFT-3 (2026-10-13: the service recording, loading-line.md duty 9,
paper S3.2 of 12 October; DRAFT-2 2026-10-09): the canonical capture files are
committed beside this README, certified_capture.R and certified_capture.py, as
this implementation ships them (sha256 6ad343fe35ef0ddb054c63914b55fce02bf01bda44e2b5cd5e59c63eacb9b144
and 81c5ee50351805bee1965a713fb1a46085a2b302ff02364df0bbce53ed16a6d4); the
emit command is certified_emit; certified_capture.do joined them on 2026-11-06 (sha256 13107da5b13fcef2ebdcbc0f6d470a8d62b8d6b091a242ad736b6e3e889dad79),
built as the Stata paragraph at the end of this file says.
Re-synced 2026-09-01 to the paper (sm:instr, sm:run, sm:audit).
Contract fixed by the paper: capture code arrives as added files in
group c plus ONE loading line inserted at each target's head (at the
first position the language permits: after a shebang, an encoding
declaration, Python's __future__ imports).  The loading line does
four things before any author code runs (2026-09-07: the set-seed mask, (f)
below, is a loading-line duty; the same duties are also installed as
per-language startup hooks so launched child processes are covered): (a) reads the seed and step env
vars, derives s_i, and seats s_i; (b) sets the per-language determinism state no
process setting reaches (Stata: set processors 1 if c(MP), set
sortseed <s_i>); (c) prints the framed seed banner to the transcript.
The capture files then (d) register the estimation hooks (R: masked
function bindings; Python: an import hook so later-imported packages
are patched) or, for Stata, which has no post-command hook and
resolves built-ins ahead of any user path, parse the run's own log
for each estimation's results; (e) write one Q record per estimation
to the step's CAPTURE FILE (constants.json capture_file_path), never
to the transcript; (f) in R and Python, mask the language's set-seed
calls so an author's reseed k seats derive(s,k) (hashing.md) — Stata's
built-in set seed cannot be masked and is disclosed instead; (g) expose
the author-callable emit command (DRAFT-1 name: certified_emit) whose
records carry author_emitted = true; (h) (2026-10-13) answer each request
the code sends through the schema's listed web libraries from the
service recording in the tree, or record it when CERTIFIED_RECORD is
set (loading-line.md duty 9; constants.json spot_check).  Capture code
may only read and print beyond these duties: it must never alter the
numbers author code computes.  The audit exempts the capture code's own registrations
(function masks, import hook, Stata log parse) by rule.
Finding 1 verifies canonicality: every "added" file is byte-identical
to the canonical file frozen HERE for its language, and each touched
target equals its before-bytes plus exactly the loading line at the
insertion point.  Freeze the exact added-file bytes and loading line
per language here at designation.
Evidence of current Stata capture: regout_capture.log in the published
sexton2019 deposit (already a separate file, i.e. the capture-file
design).

Stata (DRAFT, 2026-11-06, built with StataNow/MP 19.5): Stata has no hook that
runs after a command and cannot compute SHA-256, and its batch mode writes a
log where it starts and exits 0 whatever happened. So (a) the step starts in
the run's hooks folder with the target named by its absolute path, the
loading line loads that folder's copy of the capture file, and the file
changes to the tree root (CERTIFIED_ROOT) before author code runs; (b) s_i
arrives as CERTIFIED_STEP_SEED beside CERTIFIED_SEED and CERTIFIED_STEP, is
seated with set seed and set sortseed (set processors 1 under MP), and the
banner prints the value seated; certified_seed k seats derive(s, k) through
the run's seed helper (certified_seed.py beside the hooks, run with the
certifying program's Python), while set seed stays unmasked and disclosed;
(c) the capture file sets linesize 255 and hides its own commands in a
quietly block; (d) after the step the log is the transcript, its ending the
success test, and the rule book reads one Q record per coefficient table the
log shows (names as Stata spells them, numbers as printed, about seven
digits: set cformat allows no wider display), merging in the records
certified_emit wrote exactly (e(b), e(V), e(N), e(depvar), e(cmd) in %21x
text, .certified/step-<i>.emit, a framed CERTIFIED_EMIT mark in the log);
(e) the hook is a profile.do in the hooks folder, first on S_ADO, which
every step's environment sets to <hooks>;BASE;SITE;.;<root>/.certified/lib/stata,
the author's PERSONAL and PLUS never; a Stata a Stata step launches runs
without it (Stata cannot pass CERTIFIED_DEPTH on); (f) add-ons are vendored
flat into .certified/lib/stata/ by the packages stata.trk names.
