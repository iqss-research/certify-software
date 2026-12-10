# certified_capture.R: the capture code for R (schema-v1 capture/README.md and
# capture/loading-line.md). DRAFT canonical file; its bytes are frozen at designation.
#
# Loaded by the line source("certified_capture.R") at the head of each target. In order: read
# CERTIFIED_SEED and CERTIFIED_STEP and derive the step's seed s_i with this file's own SHA-256
# (pure R; nothing is loaded from the author's tree); seat s_i with set.seed; print the framed
# seed banner; mask set.seed in the base namespace so a request for seed k seats derive(s, k) and
# prints the framed reseed line; hook the listed estimation commands to write one Q record per
# estimation to the step's capture file (a result that cannot be written as a record prints a
# framed CERTIFIED_UNCAPTURED line instead); define the author-callable emit command certified_emit;
# answer each request sent through httr2, httr or curl from the service recording in the tree, or
# record it when CERTIFIED_RECORD is set (duty 9, paper S3.2).
# In a process a step launched (the run's startup hook sources this file there), CERTIFIED_DEPTH is
# set: the banner and the reseed lines are framed as nested, and the depth is raised by one.
# Otherwise read and print only. Loaded a second time in one process (an author's own
# source() of this file, or a launched script that is also a target after the startup hook ran),
# it does nothing, as Python's import does: the first load's seed and masks stand.

local({
  if ("certified_capture" %in% search()) return(invisible(NULL))
  SEED_MAX <- 2147483647
  TWO32 <- 4294967296

  # ---- SHA-256 over 32-bit words held as doubles (hashing.md needs no library for it) --------------
  hex32 <- function(h) strtoi(substr(h, 1, 4), 16L) * 65536 + strtoi(substr(h, 5, 8), 16L)
  K <- vapply(c(
    "428a2f98", "71374491", "b5c0fbcf", "e9b5dba5", "3956c25b", "59f111f1", "923f82a4", "ab1c5ed5",
    "d807aa98", "12835b01", "243185be", "550c7dc3", "72be5d74", "80deb1fe", "9bdc06a7", "c19bf174",
    "e49b69c1", "efbe4786", "0fc19dc6", "240ca1cc", "2de92c6f", "4a7484aa", "5cb0a9dc", "76f988da",
    "983e5152", "a831c66d", "b00327c8", "bf597fc7", "c6e00bf3", "d5a79147", "06ca6351", "14292967",
    "27b70a85", "2e1b2138", "4d2c6dfc", "53380d13", "650a7354", "766a0abb", "81c2c92e", "92722c85",
    "a2bfe8a1", "a81a664b", "c24b8b70", "c76c51a3", "d192e819", "d6990624", "f40e3585", "106aa070",
    "19a4c116", "1e376c08", "2748774c", "34b0bcb5", "391c0cb3", "4ed8aa4a", "5b9cca4f", "682e6ff3",
    "748f82ee", "78a5636f", "84c87814", "8cc70208", "90befffa", "a4506ceb", "bef9a3f7", "c67178f2"), hex32, numeric(1))
  H0 <- vapply(c("6a09e667", "bb67ae85", "3c6ef372", "a54ff53a", "510e527f", "9b05688c", "1f83d9ab", "5be0cd19"), hex32, numeric(1))
  band <- function(a, b) bitwAnd(a %/% 65536, b %/% 65536) * 65536 + bitwAnd(a %% 65536, b %% 65536)
  bxor <- function(a, b) bitwXor(a %/% 65536, b %/% 65536) * 65536 + bitwXor(a %% 65536, b %% 65536)
  bnot <- function(a) 4294967295 - a
  rotr <- function(x, n) (x %/% 2^n) + (x %% 2^n) * 2^(32 - n)
  shr <- function(x, n) x %/% 2^n
  add <- function(...) sum(...) %% TWO32

  sha256_bytes <- function(bytes) {
    len <- length(bytes)
    padded <- c(bytes, 128, rep(0, (55 - len) %% 64))
    bitlen <- len * 8
    lenbytes <- numeric(8)
    for (j in 8:1) { lenbytes[j] <- bitlen %% 256; bitlen <- bitlen %/% 256 }
    padded <- c(padded, lenbytes)
    H <- H0
    for (chunk in seq(1, length(padded), by = 64)) {
      block <- padded[chunk:(chunk + 63)]
      w <- numeric(64)
      for (t in 1:16) w[t] <- block[4 * t - 3] * 16777216 + block[4 * t - 2] * 65536 + block[4 * t - 1] * 256 + block[4 * t]
      for (t in 17:64) {
        s0 <- bxor(bxor(rotr(w[t - 15], 7), rotr(w[t - 15], 18)), shr(w[t - 15], 3))
        s1 <- bxor(bxor(rotr(w[t - 2], 17), rotr(w[t - 2], 19)), shr(w[t - 2], 10))
        w[t] <- add(w[t - 16], s0, w[t - 7], s1)
      }
      a <- H[1]; b <- H[2]; c <- H[3]; d <- H[4]; e <- H[5]; f <- H[6]; g <- H[7]; h <- H[8]
      for (t in 1:64) {
        S1 <- bxor(bxor(rotr(e, 6), rotr(e, 11)), rotr(e, 25))
        ch <- bxor(band(e, f), band(bnot(e), g))
        temp1 <- add(h, S1, ch, K[t], w[t])
        S0 <- bxor(bxor(rotr(a, 2), rotr(a, 13)), rotr(a, 22))
        maj <- bxor(bxor(band(a, b), band(a, c)), band(b, c))
        temp2 <- add(S0, maj)
        h <- g; g <- f; f <- e; e <- add(d, temp1); d <- c; c <- b; b <- a; a <- add(temp1, temp2)
      }
      H <- c(add(H[1], a), add(H[2], b), add(H[3], c), add(H[4], d), add(H[5], e), add(H[6], f), add(H[7], g), add(H[8], h))
    }
    out <- numeric(32)
    for (j in 1:8) { v <- H[j]; for (k in 4:1) { out[4 * (j - 1) + k] <- v %% 256; v <- v %/% 256 } }
    out
  }
  sha256_hex <- function(text) paste(sprintf("%02x", as.integer(sha256_bytes(as.numeric(utf8ToInt(enc2utf8(text)))))), collapse = "")

  # ---- the canonical encoding and the number spelling (enc.md; Appendix C) ------------------------
  enc_string <- function(text) {
    cps <- utf8ToInt(enc2utf8(text))
    pieces <- vapply(cps, function(cp) {
      if (cp == 34) return("\\\"")
      if (cp == 92) return("\\\\")
      if (cp >= 32 && cp <= 126) return(intToUtf8(cp))
      if (cp > 65535) { cp <- cp - 65536; return(sprintf("\\u%04x\\u%04x", 55296 + cp %/% 1024, 56320 + cp %% 1024)) }
      sprintf("\\u%04x", cp)
    }, "")
    paste0("\"", paste(pieces, collapse = ""), "\"")
  }
  enc_value <- function(value) {
    if (is.null(value)) return("null")
    if (is.logical(value) && length(value) == 1 && !is.na(value)) return(if (value) "true" else "false")
    if (is.character(value) && length(value) == 1) return(enc_string(value))
    if (is.numeric(value) && length(value) == 1) return(sprintf("%.0f", value))
    if (is.list(value)) {
      keys <- names(value)
      if (is.null(keys)) return(paste0("[", paste(vapply(value, enc_value, ""), collapse = ","), "]"))
      order <- sort(keys, method = "radix")
      return(paste0("{", paste(vapply(order, function(k) paste0(enc_string(k), ":", enc_value(value[[k]])), ""), collapse = ","), "}"))
    }
    stop("a Q record carries only text, integers, booleans, null, objects and arrays")
  }
  hexfloat <- function(x) {
    x <- as.double(x)
    if (is.na(x)) return("nan")
    if (is.infinite(x)) return(if (x > 0) "inf" else "-inf")
    b <- as.integer(writeBin(x, raw(), endian = "big"))
    sign <- if (b[1] >= 128) "-" else ""
    exponent <- (b[1] %% 128) * 16 + b[2] %/% 16
    mantissa <- paste0(sprintf("%x", b[2] %% 16), paste(sprintf("%02x", b[3:8]), collapse = ""))
    if (exponent == 0) {
      if (all(b[3:8] == 0) && b[2] %% 16 == 0) return(paste0(sign, "0x0.0p+0"))
      return(paste0(sign, "0x0.", mantissa, "p-1022"))
    }
    unbiased <- exponent - 1023
    paste0(sign, "0x1.", mantissa, "p", if (unbiased >= 0) "+" else "-", abs(unbiased))
  }
  named_numbers <- function(values) {
    if (is.null(values)) return(NULL)
    keys <- names(values)
    values <- as.double(values)
    if (is.null(keys)) keys <- as.character(seq_along(values))
    out <- lapply(values, hexfloat)
    names(out) <- keys
    out
  }

  # ---- the seed rules (hashing.md) ----------------------------------------------------------------
  be64 <- function(n) { out <- numeric(8); v <- n; for (j in 8:1) { out[j] <- v %% 256; v <- v %/% 256 }; out }
  reduce <- function(digest) {
    # 1 + (BE64(digest[0..7]) mod (2^31 - 1)), with 2^32 == 2 (mod 2^31 - 1) so no product leaves double precision
    w0 <- digest[1] * 16777216 + digest[2] * 65536 + digest[3] * 256 + digest[4]
    w1 <- digest[5] * 16777216 + digest[6] * 65536 + digest[7] * 256 + digest[8]
    1 + ((2 * (w0 %% SEED_MAX)) %% SEED_MAX + (w1 %% SEED_MAX)) %% SEED_MAX
  }
  derive <- function(domain, s, tail) reduce(sha256_bytes(c(as.numeric(utf8ToInt(domain)), be64(s), tail)))
  step_seed <- function(s, i) derive("certified-step-v1|", s, be64(i))
  # the reseed request (hashing.md, 2026-10-26; rulebook/seeds.py states this same rule): a whole number from 0 to
  # 2^64 - 1 is BE64(k), printed as its decimal (R holds every number as a double, so 7 is whole); any other request
  # contributes H(its spelling), 32 bytes, so that no text can share a tail with a number, and prints that spelling:
  # an absent request null, a whole number outside that range its decimal, a number with a fractional part, an
  # infinity or NaN its hex-float text as every captured number is spelled, text and the rest as enc's own
  spelled <- function(text) list(tail = sha256_bytes(as.numeric(utf8ToInt(text))), text = text)
  request <- function(k) {
    if (missing(k) || is.null(k)) return(spelled("null"))
    one_number <- is.numeric(k) && length(k) == 1
    whole <- one_number && is.finite(k) && k == floor(k)
    if (whole && k >= 0 && k < 2^64) return(list(tail = be64(k), text = sprintf("%.0f", k)))
    spelled(if (whole) {
      sprintf("%.0f", k)
    } else if (one_number) {
      hexfloat(k)
    } else if (is.character(k) && length(k) == 1) {
      enc_string(k)
    } else {
      tryCatch(enc_value(k), error = function(e) enc_string(paste(deparse(k), collapse = "")))
    })
  }
  reseed_of <- function(req) derive("certified-reseed-v1|", s, req$tail)    # s is this step's run seed, read below
  reseed <- function(k) reseed_of(request(k))

  # ---- the state of this step ---------------------------------------------------------------------
  for (setting in c("CERTIFIED_SEED", "CERTIFIED_STEP")) {
    if (!nzchar(Sys.getenv(setting))) stop(sprintf(paste0(
      "certified_capture.R: %s is not set. The line source(\"certified_capture.R\") was added by the certify program, ",
      "which sets it for every script it runs (certify close, certify run); to run this script on its own, remove that line."), setting),
      call. = FALSE)
  }
  s <- as.numeric(Sys.getenv("CERTIFIED_SEED"))
  step <- as.numeric(Sys.getenv("CERTIFIED_STEP"))
  depth <- suppressWarnings(as.integer(Sys.getenv("CERTIFIED_DEPTH", unset = "0")))   # 0 in the step's own process; 1, 2, ... in the processes it launched
  if (is.na(depth)) depth <- 0L
  s_i <- step_seed(s, step)
  script_argument <- grep("^--file=", commandArgs(trailingOnly = FALSE), value = TRUE)
  script <- if (length(script_argument)) sub("^--file=", "", script_argument[1]) else ""
  capture_path <- sprintf(".certified/step-%.0f.q", step)
  position <- 0

  framed <- if (depth > 0L) function(text) paste0("<<certified-nested>>", text, "<</certified-nested>>") else function(text) paste0("<<certified>>", text, "<</certified>>")
  reseed_line <- function(request_text, seated) cat(framed(sprintf("CERTIFIED_RESEED k=%s seed=%.0f", request_text, seated)), "\n", sep = "")

  emit <- function(command, coefficients, standard_errors, sample_size, dependent_variable, author_emitted) {
    record <- list(
      step = step, position = position, script = script, line = NULL, command = command,
      dependent_variable = dependent_variable, coefficients = named_numbers(coefficients),
      standard_errors = named_numbers(standard_errors),
      sample_size = if (is.null(sample_size)) NULL else as.numeric(sample_size), author_emitted = author_emitted)
    position <<- position + 1
    dir.create(dirname(capture_path), showWarnings = FALSE, recursive = TRUE)
    cat(enc_value(record), "\n", file = capture_path, append = TRUE, sep = "")
  }
  # a listed command whose result cannot be written as a record says so on the transcript, never silently
  dropped_line <- function(command, reason) {
    cat(framed(sprintf("CERTIFIED_UNCAPTURED command=%s reason=%s", command, gsub("[[:space:]]+", " ", reason))), "\n", sep = "")
  }
  emit_fit <- function(fit, command) {
    coefficients <- tryCatch(stats::coef(fit), error = function(e) NULL)
    if (is.null(coefficients) || !is.numeric(coefficients)) return(dropped_line(command, "the fit has no numeric coefficients"))
    standard_errors <- tryCatch(sqrt(diag(stats::vcov(fit))), error = function(e) NULL)
    if (!is.null(standard_errors)) names(standard_errors) <- names(coefficients)[seq_along(standard_errors)]
    sample_size <- tryCatch(stats::nobs(fit), error = function(e) NULL)
    dependent <- tryCatch(paste(deparse(stats::formula(fit)[[2]]), collapse = ""), error = function(e) NULL)
    emit(command, coefficients, standard_errors, sample_size, dependent, FALSE)
    invisible(NULL)
  }

  # ---- duty 1 and 2: seat s_i (R needs no further determinism state) ---------------------------------
  original_set_seed <- base::set.seed
  original_set_seed(s_i)

  # ---- duty 3: the framed banner names the seed seated ----------------------------------------------
  cat(framed(sprintf("certified-seed-v1 %.0f", s_i)), "\n", sep = "")
  Sys.setenv(CERTIFIED_DEPTH = as.character(depth + 1L))    # the processes this one launches frame their lines as nested

  # ---- duty 5: the set.seed mask in the base namespace, so package code is re-mapped too --------------
  masked_set_seed <- function(seed, kind = NULL, normal.kind = NULL, sample.kind = NULL) {
    req <- if (missing(seed)) request() else request(seed)
    seated <- reseed_of(req)
    original_set_seed(seated, kind = kind, normal.kind = normal.kind, sample.kind = sample.kind)
    reseed_line(req$text, seated)
    invisible(NULL)
  }
  base_env <- baseenv()
  unlockBinding("set.seed", base_env)
  assign("set.seed", masked_set_seed, envir = base_env)
  lockBinding("set.seed", base_env)

  # ---- duty 4: the estimation hooks (estimation-commands/r.txt), as masked bindings in front of the packages
  wrap <- function(name, original) {
    force(original); force(name)
    function(...) {
      call <- sys.call()
      call[[1]] <- as.name(name)
      frame <- list2env(setNames(list(original), name), parent = parent.frame())
      fit <- eval(call, envir = frame)
      tryCatch(emit_fit(fit, name), error = function(e) dropped_line(name, class(e)[1]))
      fit
    }
  }
  hooks <- new.env()
  for (name in c("lm", "glm", "nls")) assign(name, wrap(name, get(name, envir = asNamespace("stats"))), envir = hooks)
  assign("certified_emit", function(coefficients, standard_errors = NULL, sample_size = NULL, dependent_variable = NULL, command = "certified_emit") {
    emit(command, coefficients, standard_errors, sample_size, dependent_variable, TRUE)
    invisible(NULL)
  }, envir = hooks)
  assign(".certified", list(sha256_hex = sha256_hex, step_seed = step_seed, reseed = reseed, hexfloat = hexfloat, enc = enc_value), envir = hooks)
  attached <- attach(hooks, pos = 2L, name = "certified_capture", warn.conflicts = FALSE)

  package_functions <- list(lme4 = c("lmer", "glmer"), fixest = c("feols"), lfe = c("felm"), AER = c("ivreg"), ivreg = c("ivreg"),
                            plm = c("plm"), survival = c("coxph"))
  for (package in names(package_functions)) {
    local({
      package <- package
      setHook(packageEvent(package, "attach"), function(...) {
        for (name in package_functions[[package]]) {
          original <- get(name, envir = asNamespace(package))
          assign(name, wrap(name, original), envir = attached)
        }
        detach("certified_capture", character.only = TRUE)
        attached <<- attach(attached, pos = 2L, name = "certified_capture", warn.conflicts = FALSE)
      })
    })
  }
  # ---- duty 9: the service recording (paper S3.2; constants.json spot_check) ---------------------------
  # With a recording in the tree (the closure runs, the certified run, a re-execution), every request
  # sent through httr2 (req_perform), httr (its request_perform) or curl (curl_fetch_memory) is answered
  # from it, matched by method, address and body, repeated requests in recorded order; a request the
  # recording does not hold stops the step. With CERTIFIED_RECORD=1 (certify record) the requests go
  # live and are appended, credentials removed, to the file CERTIFIED_RECORDING names. Otherwise the
  # libraries are left untouched. curl's own fetch carries no readable method or body: it is matched by
  # address alone, as a GET without a body; a multipart body (httr fields) likewise.
  recording_file <- ".certified/service-recording.jsonl"
  recording_on <- identical(Sys.getenv("CERTIFIED_RECORD"), "1")
  recording_path <- Sys.getenv("CERTIFIED_RECORDING", unset = recording_file)
  if (!nzchar(recording_path)) recording_path <- recording_file
  credential_headers <- c("authorization", "x-api-key", "api-key", "cookie", "proxy-authorization", "x-auth-token", "set-cookie")
  wire_headers <- c("content-encoding", "content-length", "transfer-encoding")
  service_keys <- c("model", "model_version", "version", "system_fingerprint")
  inside_mask <- FALSE

  b64_alphabet <- c(LETTERS, letters, as.character(0:9), "+", "/")
  b64_encode <- function(bytes) {
    bytes <- as.integer(bytes)
    n <- length(bytes)
    if (n == 0) return("")
    pad <- (3 - n %% 3) %% 3
    m <- matrix(c(bytes, rep(0L, pad)), nrow = 3)
    value <- m[1, ] * 65536 + m[2, ] * 256 + m[3, ]
    text <- b64_alphabet[rbind(value %/% 262144, (value %/% 4096) %% 64, (value %/% 64) %% 64, value %% 64) + 1]
    if (pad > 0) text[(length(text) - pad + 1):length(text)] <- "="
    paste(text, collapse = "")
  }
  b64_decode <- function(text) {
    chars <- strsplit(gsub("[^A-Za-z0-9+/]", "", text), "")[[1]]
    if (!length(chars)) return(raw(0))
    values <- match(chars, b64_alphabet) - 1
    pad <- (4 - length(values) %% 4) %% 4
    m <- matrix(c(values, rep(0, pad)), nrow = 4)
    value <- m[1, ] * 262144 + m[2, ] * 4096 + m[3, ] * 64 + m[4, ]
    bytes <- as.vector(rbind(value %/% 65536, (value %/% 256) %% 256, value %% 256))
    as.raw(bytes[seq_len(length(bytes) - pad)])
  }

  # a JSON reader for the recording's own lines (objects, arrays, strings, numbers, true, false, null)
  json_parse <- function(text) {
    chars <- strsplit(text, "")[[1]]
    quotes <- which(chars == "\"")
    pos <- 1
    peek <- function() if (pos <= length(chars)) chars[pos] else ""
    skip <- function() while (peek() %in% c(" ", "\t", "\n", "\r")) pos <<- pos + 1
    expect <- function(ch) { if (peek() != ch) stop("certified_capture: the service recording is not JSON at character ", pos, call. = FALSE); pos <<- pos + 1 }
    unescape <- function(segment) {
      out <- character(0); i <- 1
      while (i <= length(segment)) {
        ch <- segment[i]
        if (ch != "\\") { out <- c(out, ch); i <- i + 1; next }
        esc <- segment[i + 1]
        if (esc == "u") {
          code <- strtoi(paste(segment[(i + 2):(i + 5)], collapse = ""), 16L); i <- i + 6
          if (code >= 55296 && code <= 56319 && identical(segment[i], "\\")) {
            low <- strtoi(paste(segment[(i + 2):(i + 5)], collapse = ""), 16L); i <- i + 6
            code <- 65536 + (code - 55296) * 1024 + (low - 56320)
          }
          out <- c(out, intToUtf8(code))
        } else {
          out <- c(out, switch(esc, n = "\n", t = "\t", r = "\r", b = "\b", f = "\f", esc)); i <- i + 2
        }
      }
      paste(out, collapse = "")
    }
    parse_string <- function() {
      expect("\"")
      start <- pos
      end <- NA
      for (candidate in quotes[quotes >= pos]) {
        k <- candidate - 1; slashes <- 0
        while (k >= start && chars[k] == "\\") { slashes <- slashes + 1; k <- k - 1 }
        if (slashes %% 2 == 0) { end <- candidate; break }
      }
      if (is.na(end)) stop("certified_capture: an unterminated string in the service recording", call. = FALSE)
      segment <- if (end > start) chars[start:(end - 1)] else character(0)
      pos <<- end + 1
      if (!any(segment == "\\")) paste(segment, collapse = "") else unescape(segment)
    }
    parse_value <- function() {
      skip()
      ch <- peek()
      if (ch == "{") {
        pos <<- pos + 1; out <- structure(list(), names = character(0)); skip()
        if (peek() == "}") { pos <<- pos + 1; return(out) }
        repeat {
          skip(); key <- parse_string(); skip(); expect(":"); value <- parse_value()
          out[key] <- list(value)
          skip()
          if (peek() == ",") { pos <<- pos + 1; next }
          expect("}"); return(out)
        }
      }
      if (ch == "[") {
        pos <<- pos + 1; out <- list(); skip()
        if (peek() == "]") { pos <<- pos + 1; return(out) }
        repeat {
          out[[length(out) + 1]] <- parse_value(); skip()
          if (peek() == ",") { pos <<- pos + 1; next }
          expect("]"); return(out)
        }
      }
      if (ch == "\"") return(parse_string())
      rest <- paste(chars[pos:min(pos + 4, length(chars))], collapse = "")
      if (startsWith(rest, "true")) { pos <<- pos + 4; return(TRUE) }
      if (startsWith(rest, "false")) { pos <<- pos + 5; return(FALSE) }
      if (startsWith(rest, "null")) { pos <<- pos + 4; return(NULL) }
      start <- pos
      while (peek() %in% c("-", "+", ".", "e", "E", as.character(0:9))) pos <<- pos + 1
      if (pos == start) stop("certified_capture: the service recording is not JSON at character ", pos, call. = FALSE)
      as.numeric(paste(chars[start:(pos - 1)], collapse = ""))
    }
    value <- parse_value()
    skip()
    value
  }

  load_recording <- function(path) {
    queues <- new.env(parent = emptyenv())
    for (line in readLines(path, warn = FALSE, encoding = "UTF-8")) {
      if (!nzchar(trimws(line))) next
      record <- json_parse(line)
      key <- paste(toupper(record$method), record$url, if (is.null(record$request_body)) "" else record$request_body, sep = "\n")
      assign(key, c(get0(key, envir = queues, ifnotfound = list()), list(record)), envir = queues)
    }
    queues
  }
  replay <- if (!recording_on && file.exists(recording_file)) load_recording(recording_file) else NULL
  replay_answer <- function(method, url, body) {
    key <- paste(toupper(method), url, b64_encode(body), sep = "\n")
    queue <- get0(key, envir = replay, ifnotfound = list())
    if (!length(queue)) stop(sprintf("certified_capture: the service recording holds no answer for %s %s (a body of %d bytes); record the run again with `certify record`",
                                     toupper(method), url, length(body)), call. = FALSE)
    record <- queue[[1]]
    assign(key, queue[-1], envir = replay)
    headers <- record$response_headers
    if (is.null(headers) || !length(headers)) headers <- structure(list(), names = character(0))
    list(status = as.integer(record$status), headers = lapply(headers, as.character), body = b64_decode(if (is.null(record$response_body)) "" else record$response_body))
  }

  as_raw <- function(x) if (is.raw(x)) x else if (is.character(x) && length(x) == 1) charToRaw(enc2utf8(x)) else NULL
  clean_headers <- function(headers, drop) {
    headers <- as.list(headers)
    keep <- !(tolower(names(headers)) %in% drop)
    out <- lapply(headers[keep], function(v) paste(as.character(v), collapse = ", "))
    if (!length(out)) out <- structure(list(), names = character(0))
    out
  }
  service_of <- function(content) {
    text <- tryCatch(rawToChar(content), error = function(e) "")
    if (!startsWith(trimws(text), "{")) return(NULL)
    parsed <- tryCatch(json_parse(text), error = function(e) NULL)
    if (!is.list(parsed)) return(NULL)
    found <- Filter(function(v) is.character(v) && length(v) == 1, parsed[intersect(service_keys, names(parsed))])
    if (length(found)) found else NULL
  }
  record_call <- function(method, url, request_headers, body, status, response_headers, content) {
    record <- list(method = toupper(method), url = url, request_headers = clean_headers(request_headers, credential_headers),
                   request_body = b64_encode(body), status = as.numeric(status),
                   response_headers = clean_headers(response_headers, c(credential_headers, wire_headers)),
                   response_body = b64_encode(content), service = service_of(content))
    dir.create(dirname(recording_path), showWarnings = FALSE, recursive = TRUE)
    cat(enc_value(record), "\n", file = recording_path, append = TRUE, sep = "")
  }

  httr2_mask <- function(original) function(req, ...) {
    type <- httr2:::req_get_body_type(req)
    body <- switch(type, empty = raw(0), raw = , string = as_raw(req$body$data), json = , form = charToRaw(enc2utf8(httr2:::req_body_render(req))), NULL)
    if (is.null(body)) body <- raw(0)
    method <- req$method
    if (is.null(method)) method <- if (type == "empty") "GET" else "POST"
    if (!is.null(replay)) {
      answer <- replay_answer(method, req$url, body)
      resp <- httr2::response(status_code = answer$status, url = req$url, method = method, headers = answer$headers, body = answer$body)
      return(httr2:::handle_resp(req, resp))
    }
    inside_mask <<- TRUE
    on.exit(inside_mask <<- FALSE)
    resp <- original(req, ...)
    if (recording_on) record_call(method, req$url, unclass(req$headers), body, httr2::resp_status(resp), unclass(resp$headers),
                                  if (httr2::resp_has_body(resp)) httr2::resp_body_raw(resp) else raw(0))
    resp
  }
  httr_mask <- function(original) function(req, handle, refresh = TRUE) {
    body <- as_raw(req$options$postfields)
    if (is.null(body)) body <- raw(0)
    if (!is.null(replay)) {
      answer <- replay_answer(req$method, req$url, body)
      headers <- httr:::insensitive(answer$headers)
      return(httr:::response(url = req$url, status_code = answer$status, headers = headers,
                             all_headers = list(list(status = answer$status, version = "HTTP/1.1", headers = headers)),
                             cookies = NULL, content = answer$body, date = Sys.time(), times = NULL, request = req, handle = handle))
    }
    inside_mask <<- TRUE
    on.exit(inside_mask <<- FALSE)
    resp <- original(req, handle, refresh)
    if (recording_on) record_call(req$method, req$url, as.list(req$headers), body, resp$status_code, as.list(resp$headers), resp$content)
    resp
  }
  curl_mask <- function(original) function(url, handle = curl::new_handle()) {
    if (inside_mask) return(original(url, handle))
    if (!is.null(replay)) {
      answer <- replay_answer("GET", url, raw(0))
      header_text <- paste0("HTTP/1.1 ", answer$status, " recorded\r\n", paste0(names(answer$headers), ": ", unlist(answer$headers), "\r\n", collapse = ""), "\r\n")
      type <- answer$headers[["content-type"]]
      if (is.null(type)) type <- answer$headers[["Content-Type"]]
      return(list(url = url, status_code = answer$status, type = if (is.null(type)) "" else type, headers = charToRaw(header_text),
                  modified = NA, times = numeric(0), content = answer$body))
    }
    res <- original(url, handle)
    if (recording_on) record_call("GET", url, list(), raw(0), res$status_code, curl::parse_headers_list(res$headers), res$content)
    res
  }
  install_in_namespace <- function(package, name, make_mask) {
    apply_mask <- function(...) {
      ns <- asNamespace(package)
      original <- get(name, envir = ns)
      if (isTRUE(attr(original, "certified_mask"))) return(invisible(NULL))
      mask <- make_mask(original)
      attr(mask, "certified_mask") <- TRUE
      for (env in c(list(ns), if (paste0("package:", package) %in% search()) list(as.environment(paste0("package:", package))) else list())) {
        if (!exists(name, envir = env, inherits = FALSE)) next
        unlockBinding(name, env)
        assign(name, mask, envir = env)
        lockBinding(name, env)
      }
      invisible(NULL)
    }
    if (package %in% loadedNamespaces()) apply_mask()
    setHook(packageEvent(package, "onLoad"), apply_mask)
    setHook(packageEvent(package, "attach"), apply_mask)
  }
  if (!is.null(replay) || recording_on) {
    install_in_namespace("httr2", "req_perform", httr2_mask)
    install_in_namespace("httr", "request_perform", httr_mask)
    install_in_namespace("curl", "curl_fetch_memory", curl_mask)
  }

  # duty 10 (loading-line.md, 2026-10-19, DRAFT): what this process loaded, recorded when it ends: one line
  # [language, name, version, path, priority] per loaded namespace, appended to the file CERTIFIED_LOADED
  # names (outside the tree). Closing refuses a library loaded from outside the deposited files; a base or
  # recommended package is the runtime's own. Nothing is recorded without the setting.
  record_loaded <- function() {
    target <- Sys.getenv("CERTIFIED_LOADED")
    if (!nzchar(target)) return(invisible(NULL))
    for (ns in loadedNamespaces()) {
      path <- tryCatch(getNamespaceInfo(ns, "path"), error = function(e) NULL)
      if (is.null(path) || !is.character(path) || !nzchar(path[1])) next
      description <- tryCatch(suppressWarnings(utils::packageDescription(ns, lib.loc = dirname(path[1]))), error = function(e) NULL)
      field <- function(name) if (is.null(description) || is.null(description[[name]])) "" else as.character(description[[name]])
      row <- c("R", ns, field("Version"), path[1], field("Priority"))
      cat("[", paste(vapply(row, enc_string, character(1)), collapse = ", "), "]\n", file = target, append = TRUE, sep = "")
    }
    invisible(NULL)
  }
  reg.finalizer(.GlobalEnv, function(e) record_loaded(), onexit = TRUE)

  invisible(NULL)
})
