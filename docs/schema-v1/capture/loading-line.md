STATUS: DRAFT-5 (2026-10-19, later: on Windows the base interpreter's DLLs folder counts as the standard library in duty 10; 2026-10-19: duty 10, the record of what a run loaded, and the isolation the runs execute under; 2026-10-13: duty 9, the service recording of paper S3.2 of 12 October; DRAFT-2 2026-10-09: duty 5 as this capture code does it; the canonical files are committed beside capture/README.md); freeze with the capture code itself.
Re-synced 2026-09-01 to the paper.

seed_env_var   = CERTIFIED_SEED     (decimal string of the run's seed s; s0 for closure runs)
step_env_var   = CERTIFIED_STEP     (decimal string of the step index i; the loading line derives
                                     s_i = derive(s,i) and seats it; reseeds derive(s,k); 2026-09-07)
seed banner    = exactly one framed line per target transcript:
                 <<certified>>certified-seed-v1 <s_i><</certified>>
                 (finding 2 requires exactly one framed banner carrying
                 the step's seed; a runtime's own log header may precede
                 it; a process the step launches prints a NESTED frame
                 <<certified-nested>>...<</certified-nested>> that
                 finding 2 does not count; 2026-09-07)
author_key_path= author_key.pub     (a file of group u, Ed25519 public
                 key, 64 hex chars)
capture file   = .certified/step-<i>.q  (one per step; Q records, one
                 enc(record) per line; hashed as a written file)
working dir    = the scratch copy's root, for every step

Loading line, inserted at the first position the language permits
(exact bytes frozen at designation):
  R:      source("certified_capture.R")      — line 1 (after a shebang
                                                if present)
  Stata:  do "certified_capture.do"          — line 1
  Python: import certified_capture           — after any shebang,
                                                encoding cookie,
                                                docstring, and
                                                from __future__ imports

Each certified_capture.* (an "added" file of group c) must, in order:
    1. read CERTIFIED_SEED and CERTIFIED_STEP, compute s_i = derive(s, i)
     by hashing.md's per-step rule, and seat s_i by the language's
     set-seed (set.seed / set seed / random.seed + numpy.random.seed;
     2026-10-19: numpy's generator is seated at numpy's first import,
     which gives the author's code the same state as seating at the
     loading line and keeps an unused numpy out of duty 10's record);
     the banner of duty 3 prints the value actually seated (the
     generator's state after seating where the language exposes it),
     never a separately computed value (2026-09-07);
  2. set determinism state: Stata `if c(MP) set processors 1`,
     `set sortseed <s_i>`; R/Python nothing beyond the process settings;
  3. print the framed seed banner to the transcript;
  4. register the estimation hooks (estimation-commands/<lang>.txt)
     that write one Q record per estimation to the capture file, in
     the q-record.json form (hex-float numbers); Stata: parse the log;
  5. R/Python: mask every call through which an author's seed enters, so
     that a request for seed k seats derive(s,k) and prints the framed
     reseed line. R: set.seed. Python: random.seed and random.Random;
     numpy.random.seed, default_rng, RandomState (constructor and .seed),
     PCG64, PCG64DXSM, MT19937, Philox, SFC64, SeedSequence;
     torch.manual_seed, torch.cuda.manual_seed, torch.cuda.manual_seed_all.
     A generator object (numpy Generator, BitGenerator, SeedSequence)
     handed to a masked call passes through untouched: its stream was set
     where it was made. Masks are installed where package code resolves
     the call (R base namespace binding; Python module attributes), so a
     package's random_state= reaches the mask. Duty 8 installs the same
     masks in every process a step launches (2026-10-09);
  6. define the author-callable emit command (certified_emit);
  7. read and print only otherwise -- never alter author state.
  8. (2026-09-07) the same duties are installed as per-language startup
     hooks in the run's environment -- R_PROFILE_USER, a Python site
     hook on PYTHONPATH, Stata profile.do in the hooks folder, first on
     the ado-path S_ADO (2026-11-06) --
     so a process a target launches (system, subprocess, shell) runs
     seeded under the caller's s_i, masked, and captured, with a nested
     banner (the hook frames its banner as nested when CERTIFIED_DEPTH,
     set by the loading line, is present); masks are installed where
     package code resolves the call (R base namespace binding; Python
     module attributes). Stata's hook is that profile.do, outside the
     tree, never in P*; it loads the capture file noisily (a startup file
     runs with its output off) and records [pid, 0, s_i]; a Stata that a
     Stata step launches runs without it, since Stata cannot pass
     CERTIFIED_DEPTH on (2026-11-06). If CERTIFIED_SEED is absent
     the hook prints a framed 'unseeded' line, which finding 5 reads as
     the unhooked-process mark; closure refuses launches with
     hook-dropping flags (constants.json) so honest deposits never
     reach that state.
  9. (2026-10-13, paper S3.2) the service recording: when the tree holds
     the schema-named recording (.certified/service-recording.jsonl),
     answer every request sent through the listed web libraries
     (constants.json spot_check web_libraries) from it, matched by
     method, address and body, repeated identical requests in recorded
     order, and stop the step on a request it does not hold; when
     CERTIFIED_RECORD is 1 (certify record), send the requests live and
     append each, with its response and with credentials removed, to the
     file CERTIFIED_RECORDING names; otherwise leave the libraries
     untouched. The hook of duty 8 carries the same duty into launched
     processes.
 10. (2026-10-19, this implementation, DRAFT) the record of what the
     process loaded: when it ends, append to the file CERTIFIED_LOADED
     names (outside the tree, beside the hook records) one JSON array
     [language, name, version, path, priority] per add-on library the
     process had loaded, the standard library, the capture code and the
     startup hook left out (R: every loaded namespace with its installed
     path and its DESCRIPTION's Version and Priority; Python: every
     top-level module whose origin lies outside the standard library;
     on Windows the base interpreter's DLLs folder, which holds the
     standard library's compiled modules, is the standard library's too).
     Nothing is recorded without the setting. The author's program reads
     the record after every run and refuses, as refusal (i) observed at
     run time, a library loaded from outside the deposited files that is
     not the runtime's own (R's base and recommended packages): the
     arbiter the static audit of family 1 cannot be. The hook of duty 8
     carries the duty into launched processes.

The runs execute in isolation (this implementation, 2026-10-19; paper
S2.3 and the instructions' Step 1b): Python in a private virtual
environment over the author's interpreter (the standard library and the
tree's library root alone; `python3` by name resolves to it); R with
R_LIBS_USER, R_LIBS_SITE and R_ENVIRON_USER pointed at folders that do not
exist (an empty value meant "the default"); HOME a private empty folder;
the network denied by the platform's own means, the first that works of
the macOS sandbox (sandbox-exec; this machine's own addresses reachable,
so local workers talk), a Linux network namespace with its loopback raised
(unshare -rn, where an unprivileged user may map a user namespace; local
addresses reachable), a Linux network namespace without one (unshare -Un:
Ubuntu 24.04 and later let an unprivileged user make the namespaces but
not raise the loopback, so no address is reachable, this machine's own
included), the kernel's syscall filter (seccomp, refusing every socket but
a local pipe, where no namespace can be made), and always by proxy
settings pointing at a closed port, which on Windows are the only means
(2026-10-21: on Ubuntu 24.04 the runs had fallen
to the proxy settings and a plain socket reached the internet); a
recording run (duty 9) keeps the network. kappa records the means as
network_isolation (fields/capsule.json).

Per-language success test (finding 2, "every step completed"):
  R, Python: exit status 0.
  Stata: batch mode returns 0 even on error, so the test is the
  absence of an error trailer `r(<n>);` in the step's log, per the
  regex frozen here at designation. The log is the step's transcript:
  the step starts in the run's hooks folder, outside the tree, with the
  target named by its absolute path (batch Stata writes the log where it
  starts, named after the target), and the capture file changes to the
  tree root, CERTIFIED_ROOT, before author code runs; the ending "end of
  do-file" alone counts as exit 0, `r(<n>);` as n (2026-11-06). Stata's
  s_i arrives as CERTIFIED_STEP_SEED (no SHA-256 in Stata); the banner
  prints the value seated and the checker recomputes it as before.
