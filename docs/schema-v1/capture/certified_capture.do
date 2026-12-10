quietly {
    // certified_capture.do: the Stata capture file of replication certification (schema-v1 capture/README.md and
    // loading-line.md). The certify program adds this file to the deposited files and inserts the line
    // do "certified_capture.do" at the head of each Stata target. It reads and prints only: it never alters the
    // numbers author code computes. Stata has no hook that runs after a command, so the program reads the
    // estimation results from the run's own log after the run; certified_emit writes the current estimation's
    // results exactly, and certified_seed k seats derive(s, k) in place of set seed, which cannot be masked and is
    // disclosed by the audit instead. DRAFT, 6 November 2026.
    if "$CERTIFIED_STATA_LOADED" == "1" {
        exit                                   // a second load, by a target that another target invokes, does nothing
    }
    local seed : environment CERTIFIED_SEED
    local step : environment CERTIFIED_STEP
    local step_seed : environment CERTIFIED_STEP_SEED
    if "`seed'" == "" | "`step'" == "" | "`step_seed'" == "" {
        noisily display as error `"certified_capture.do: CERTIFIED_SEED, CERTIFIED_STEP and CERTIFIED_STEP_SEED are not all set. The line do "certified_capture.do" was added by the certify program, which sets them for every script it runs (certify close, certify run); to run this script on its own, remove that line."'
        exit 198
    }
    global CERTIFIED_STATA_LOADED 1
    global CERTIFIED_STATA_SEED `seed'
    global CERTIFIED_STATA_STEP `step'
    global CERTIFIED_STATA_EMITTED 0
    local depth : environment CERTIFIED_DEPTH
    if "`depth'" == "" local depth 0
    if `depth' > 0 {                           // a process a step launched frames its lines as nested
        global CERTIFIED_STATA_OPEN "<<certified-nested>>"
        global CERTIFIED_STATA_CLOSE "<</certified-nested>>"
    }
    else {
        global CERTIFIED_STATA_OPEN "<<certified>>"
        global CERTIFIED_STATA_CLOSE "<</certified>>"
    }
    local root : environment CERTIFIED_ROOT
    if "`root'" != "" cd "`root'"              // the step starts outside the tree, so that Stata's batch log never lands among the deposited files
    * duty 2: the determinism state no process setting reaches
    if c(MP) set processors 1
    set sortseed `step_seed'
    set linesize 255                           // names and numbers print whole, so the log can be read
    set more off
    * duty 1: seat s_i
    set seed `step_seed'
    * duty 3: the framed banner names the seed seated
    noisily display "${CERTIFIED_STATA_OPEN}certified-seed-v1 `step_seed'${CERTIFIED_STATA_CLOSE}"

    * duty 5: an author's request for seed k seats derive(s, k) and prints the framed reseed line; the helper
    * (certified_seed.py, beside the run's hooks) holds the rule book's arithmetic, which Stata cannot compute
    capture program drop certified_seed
    program define certified_seed
        version 14
        args k
        if "`k'" == "" {
            display as error "certified_seed: a seed is needed, as in certified_seed 12345"
            exit 198
        }
        local python : environment CERTIFIED_PYTHON
        local helper : environment CERTIFIED_SEED_HELPER
        tempfile out
        shell "`python'" "`helper'" reseed $CERTIFIED_STATA_SEED "`k'" > "`out'"
        local seated ""
        tempname fh
        capture file open `fh' using "`out'", read text
        if _rc == 0 {
            file read `fh' seated
            file close `fh'
        }
        if !regexm("`seated'", "^[0-9]+$") {
            display as error "certified_seed: the seed helper gave no seed for `k'"
            exit 198
        }
        set seed `seated'
        display "${CERTIFIED_STATA_OPEN}CERTIFIED_RESEED k=`k' seed=`seated'${CERTIFIED_STATA_CLOSE}"
    end

    * duty 6: the author-callable emit command: the estimation results in memory (e(b), e(V), e(N), e(depvar),
    * e(cmd)), each number as %21x prints it, to the step's emit file, which the program turns into Q records
    capture program drop certified_emit
    program define certified_emit
        version 14
        syntax [, Command(string) Dependent(string) N(string)]
        capture confirm matrix e(b)
        if _rc {
            display as error "certified_emit: no estimation results are in memory (e(b))"
            exit 198
        }
        tempname b V
        matrix `b' = e(b)
        capture matrix `V' = e(V)
        local has_v = (_rc == 0)
        local equations : coleq `b'
        local distinct : list uniq equations
        if `: word count `distinct'' > 1 local names : colfullnames `b'      // equation:name in a multi-equation model, as the log shows them
        else local names : colnames `b'
        local k : word count `names'
        if "`command'" == "" local command "`e(cmd)'"
        if "`dependent'" == "" local dependent "`e(depvar)'"
        if "`n'" == "" local n = e(N)
        global CERTIFIED_STATA_EMITTED = $CERTIFIED_STATA_EMITTED + 1
        capture mkdir ".certified"
        tempname fh
        quietly file open `fh' using ".certified/step-${CERTIFIED_STATA_STEP}.emit", write text append
        file write `fh' "${CERTIFIED_STATA_EMITTED}" _tab "`command'" _tab "`dependent'" _tab "`n'"
        forvalues j = 1/`k' {
            local name : word `j' of `names'
            local coefficient : display %21x el(`b', 1, `j')
            local error ""
            if `has_v' local error : display %21x sqrt(el(`V', `j', `j'))
            file write `fh' _tab "`name'" _tab "`coefficient'" _tab "`error'"
        }
        file write `fh' _n
        file close `fh'
        display "${CERTIFIED_STATA_OPEN}CERTIFIED_EMIT ${CERTIFIED_STATA_EMITTED}${CERTIFIED_STATA_CLOSE}"
    end
}
