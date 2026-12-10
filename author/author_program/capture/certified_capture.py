"""certified_capture.py: the capture code for Python (schema-v1 capture/README.md and
capture/loading-line.md). DRAFT canonical file; its bytes are frozen at designation.

Loaded by the line `import certified_capture` at the head of each target. In order: read
CERTIFIED_SEED and CERTIFIED_STEP and derive the step's seed s_i with this file's own hashing
(the standard library's hashlib, imported with the script's folder taken off the search path);
seat s_i in random and, when numpy is present, in numpy.random; print the framed seed banner;
mask every call through which an author's seed enters (audit-patterns/README.md, family 3:
random.seed and random.Random; numpy.random.seed, default_rng, RandomState, the bit generators
PCG64, PCG64DXSM, MT19937, Philox and SFC64, and SeedSequence; torch.manual_seed and
torch.cuda.manual_seed) so a request for seed k seats derive(s, k) and prints the framed reseed
line, while a generator object handed to numpy passes through untouched, its stream having been
set where it was made; hook the listed estimation commands to write one Q record per estimation
to the step's capture file (a result that cannot be written as a record prints a framed
CERTIFIED_UNCAPTURED line instead); define the author-callable emit command; answer each request sent
through the listed web libraries from the service recording in the tree, or record it when
CERTIFIED_RECORD is set (duty 9, paper S3.2). Otherwise read and print only. The rule book's audit
(rulebook/audit.py) lists the same forms as re-mapped.

In a process a step launched (the run's startup hook loads this file there; loading-line.md duty
8), CERTIFIED_DEPTH is set: the banner and the reseed lines are then framed as nested, and the
depth is raised by one for the processes this one launches.
"""

import numbers as _numbers
import os as _os
import sys as _sys

_AT_START = frozenset(_sys.modules)                        # what the interpreter had loaded before this file ran: startup files, never the author's
_SCRIPT = _sys.argv[0] if _sys.argv and _sys.argv[0] else ""
_SCRIPT_DIR = _os.path.dirname(_os.path.abspath(_SCRIPT)) if _SCRIPT else _os.getcwd()
_saved_path = list(_sys.path)
_sys.path[:] = [p for p in _sys.path if p not in ("", ".", _SCRIPT_DIR, _os.getcwd())]
try:
    import base64 as _base64
    import email.message as _email_message
    import hashlib as _hashlib
    import importlib.abc as _abc
    import importlib.machinery as _machinery
    import importlib.util as _util
    import io as _io
    import atexit as _atexit
    import json as _json
    import random as _random
    import sysconfig as _sysconfig
finally:
    _sys.path[:] = _saved_path

_SEED_MAX = 2**31 - 1
_STEP_DOMAIN = b"certified-step-v1|"
_RESEED_DOMAIN = b"certified-reseed-v1|"
_FRAME_OPEN, _FRAME_CLOSE = "<<certified>>", "<</certified>>"
_NESTED_OPEN, _NESTED_CLOSE = "<<certified-nested>>", "<</certified-nested>>"
_CAPTURE_FILE = ".certified/step-{i}.q"


# ---- the canonical encoding and the number spelling (enc.md; Appendix C) ------------------------------

def _escape(text):
    out = ['"']
    for ch in text:
        cp = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif 0x20 <= cp <= 0x7E:
            out.append(ch)
        elif cp > 0xFFFF:
            cp -= 0x10000
            out.append("\\u%04x\\u%04x" % (0xD800 + (cp >> 10), 0xDC00 + (cp & 0x3FF)))
        else:
            out.append("\\u%04x" % cp)
    out.append('"')
    return "".join(out)


def _enc(value):
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, str):
        return _escape(value)
    if isinstance(value, dict):
        return "{" + ",".join(_escape(k) + ":" + _enc(value[k]) for k in sorted(value)) + "}"
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(_enc(v) for v in value) + "]"
    raise TypeError("a Q record carries only text, integers, booleans, null, objects and arrays")


def _number(value):
    """The canonical hex-float spelling of one captured number (float.hex; inf, -inf, nan)."""
    return float(value).hex()


# ---- the seeds (hashing.md) --------------------------------------------------------------------------

def _reduce(digest):
    return 1 + (int.from_bytes(digest[:8], "big") % _SEED_MAX)


def _derive(domain, s, tail):
    return _reduce(_hashlib.sha256(domain + int(s).to_bytes(8, "big") + tail).digest())


def step_seed(s, i):
    return _derive(_STEP_DOMAIN, s, int(i).to_bytes(8, "big"))


def _request(k):
    """The tail hashed for a reseed request and the text the reseed line prints (hashing.md,
    2026-10-26; rulebook/seeds.py states this same rule): a whole number from 0 to 2^64 - 1, however
    it is held (7 or 7.0, a numpy integer), is BE64(k), printed as its decimal; any other request
    contributes H(its spelling), 32 bytes, so that no text can share a tail with a number, and
    prints that spelling: an absent request null, a whole number outside that range its decimal, a
    number with a fractional part, an infinity or NaN its hex-float text as every captured number
    is spelled, a boolean, text or list enc's own."""
    if k is None:
        text = "null"
    else:
        if isinstance(k, _numbers.Real) and not isinstance(k, _numbers.Integral):
            k = float(k)                      # numpy's floats included
            if k.is_integer():
                k = int(k)
        if isinstance(k, _numbers.Integral) and not isinstance(k, bool):
            k = int(k)
            if 0 <= k < 2**64:
                return k.to_bytes(8, "big"), str(k)
            text = str(k)
        elif isinstance(k, float):
            text = _number(k)
        else:
            try:
                text = _enc(k)
            except TypeError:                 # a value enc has no form for: its Python spelling, as text
                text = _escape(repr(k))
    return _hashlib.sha256(text.encode("ascii")).digest(), text


def reseed(s, k):
    tail, _ = _request(k)
    return _derive(_RESEED_DOMAIN, s, tail)


# ---- the state of this step ---------------------------------------------------------------------------

def _required_setting(name):
    """A setting the certify program gives every script it runs; without it no seed can be seated."""
    text = _os.environ.get(name)
    if not text:
        raise SystemExit("certified_capture: %s is not set. The line `import certified_capture` was added by the certify program, "
                         "which sets it for every script it runs (certify close, certify run); to run this script on its own, "
                         "remove that line." % name)
    return int(text)


_S = _required_setting("CERTIFIED_SEED")
_STEP = _required_setting("CERTIFIED_STEP")
_DEPTH = int(_os.environ.get("CERTIFIED_DEPTH") or 0)        # 0 in the step's own process; 1, 2, ... in the processes it launched
_S_I = step_seed(_S, _STEP)
_CAPTURE_PATH = _CAPTURE_FILE.format(i=_STEP)
_position = 0


def _print(line):
    _sys.stdout.write(line + "\n")
    _sys.stdout.flush()


def _framed(text):
    return _NESTED_OPEN + text + _NESTED_CLOSE if _DEPTH else _FRAME_OPEN + text + _FRAME_CLOSE


def _reseed_line(request_text, seated):
    _print(_framed("CERTIFIED_RESEED k=%s seed=%d" % (request_text, seated)))


def _dropped_line(command, reason):
    """A listed command whose result cannot be written as a record says so on the transcript, never silently."""
    _print(_framed("CERTIFIED_UNCAPTURED command=%s reason=%s" % (command, " ".join(str(reason).split()))))


def _author_line():
    """The line of the target script that is running: the innermost frame in that file."""
    frame = _sys._getframe(1)
    script = _os.path.abspath(_SCRIPT) if _SCRIPT else None
    while frame is not None:
        if script and _os.path.abspath(frame.f_code.co_filename) == script:
            return frame.f_lineno
        frame = frame.f_back
    return None


def _emit(command, coefficients, standard_errors, sample_size, dependent_variable, author_emitted):
    global _position
    record = {
        "step": _STEP, "position": _position, "script": _SCRIPT, "line": _author_line(), "command": command,
        "dependent_variable": dependent_variable,
        "coefficients": {str(k): _number(v) for k, v in coefficients.items()},
        "standard_errors": {str(k): _number(v) for k, v in standard_errors.items()} if standard_errors is not None else None,
        "sample_size": int(sample_size) if sample_size is not None else None,
        "author_emitted": bool(author_emitted),
    }
    _position += 1
    _os.makedirs(_os.path.dirname(_CAPTURE_PATH), exist_ok=True)
    with open(_CAPTURE_PATH, "a", encoding="ascii") as handle:
        handle.write(_enc(record) + "\n")


def certified_emit(coefficients, standard_errors=None, sample_size=None, dependent_variable=None, command="certified_emit"):
    """The author-callable capture command: bind an estimate no listed command produced."""
    _emit(command, dict(coefficients), dict(standard_errors) if standard_errors is not None else None, sample_size, dependent_variable, True)


# ---- the masks (paper 2.3; Appendix C, "the masks") ---------------------------------------------------

_original_random_seed = _random.seed


def _seat(request):
    """An author's seed request, re-mapped to derive(s, k) and announced on the transcript."""
    seated = reseed(_S, request)
    _reseed_line(_request(request)[1], seated)
    return seated


def _masked_random_seed(a=None, version=2):
    _original_random_seed(_seat(a), version)


class _MaskedRandom(_random.Random):
    """random.Random: its constructor seeds through seed(), so one mask covers both."""

    def seed(self, a=None, version=2):
        super().seed(_seat(a), version)


_MaskedRandom.__name__ = _MaskedRandom.__qualname__ = "Random"


def _patch_numpy_random(module):
    """Seat s_i, then mask each entry point of a seed: seed, default_rng, RandomState (its
    constructor and its seed method), the bit generators and SeedSequence. A generator object
    (Generator, BitGenerator, SeedSequence) passes through untouched: its stream was set where it
    was made, by a masked call or by a form the audit discloses."""
    passthrough = (module.Generator, module.BitGenerator, module.SeedSequence)

    def seat(request):
        return request if isinstance(request, passthrough) else _seat(request)

    original_seed, original_default_rng = module.seed, module.default_rng
    original_seed(_S_I)

    def masked_seed(seed=None):
        original_seed(seat(seed))

    def masked_default_rng(seed=None):
        return original_default_rng(seat(seed))

    class MaskedRandomState(module.RandomState):
        def __init__(self, seed=None):
            super().__init__(seat(seed))

        def seed(self, seed=None):
            super().seed(seat(seed))

    class MaskedSeedSequence(module.SeedSequence):
        def __init__(self, entropy=None, **options):
            root = not options.get("spawn_key")                 # a spawned child keeps its parent's masked entropy
            super().__init__(seat(entropy) if root else entropy, **options)

    def masked_bit_generator(base):
        class Masked(base):
            def __init__(self, seed=None, *args, **options):
                given_key = options.get("key") is not None       # Philox(key=...): the state itself, no seed to re-map
                super().__init__(seed if given_key else seat(seed), *args, **options)
        Masked.__name__ = Masked.__qualname__ = base.__name__
        return Masked

    for cls in (MaskedRandomState, MaskedSeedSequence):
        cls.__name__ = cls.__qualname__ = cls.__mro__[1].__name__
    module.seed, module.default_rng = masked_seed, masked_default_rng
    module.RandomState, module.SeedSequence = MaskedRandomState, MaskedSeedSequence
    for name in ("PCG64", "PCG64DXSM", "MT19937", "Philox", "SFC64"):
        base = getattr(module, name, None)
        if base is not None:
            setattr(module, name, masked_bit_generator(base))


def _patch_torch(module):
    def masked(original):
        def manual_seed(seed):
            return original(_seat(seed))
        return manual_seed

    module.manual_seed = masked(module.manual_seed)
    cuda = getattr(module, "cuda", None)
    for name in ("manual_seed", "manual_seed_all"):
        if cuda is not None and hasattr(cuda, name):
            setattr(cuda, name, masked(getattr(cuda, name)))


# ---- the estimation hooks (estimation-commands/python.txt) -------------------------------------------

def _positional_names(count):
    return ["x%d" % i for i in range(count)]


def _names(values):
    """The labels a result carries (a pandas index), else x0, x1, ... by position."""
    index = getattr(values, "index", None)
    if index is not None:
        return [str(name) for name in index]
    return _positional_names(len(values))


def _mapping(values, names=None):
    names = names or _names(values)
    return {name: float(v) for name, v in zip(names, list(values))}


def _statsmodels_record(model, result):
    params = result.params
    names = list(getattr(result.model, "exog_names", None) or _names(params))
    standard_errors = getattr(result, "bse", None)
    return {
        "coefficients": _mapping(params, names),
        "standard_errors": _mapping(standard_errors, names) if standard_errors is not None else None,
        "sample_size": int(result.nobs) if getattr(result, "nobs", None) is not None else None,
        "dependent_variable": str(getattr(model, "endog_names", None)) if getattr(model, "endog_names", None) is not None else None,
    }


def _sklearn_record(model, result, args, kwargs):
    coef = list(getattr(model, "coef_", []))
    if coef and hasattr(coef[0], "__len__"):
        coef = list(coef[0])
    names = [str(n) for n in getattr(model, "feature_names_in_", [])] or _positional_names(len(coef))
    coefficients = dict(zip(names, coef))
    if getattr(model, "fit_intercept", False):
        intercept = model.intercept_
        coefficients["intercept"] = float(intercept[0] if hasattr(intercept, "__len__") else intercept)
    x = args[0] if args else kwargs.get("X")
    y = args[1] if len(args) > 1 else kwargs.get("y")
    return {
        "coefficients": coefficients, "standard_errors": None,
        "sample_size": int(len(x)) if x is not None else None,
        "dependent_variable": str(getattr(y, "name", None)) if getattr(y, "name", None) is not None else None,
    }


def _wrap_fit(cls, command, describe):
    original = cls.fit

    def fit(self, *args, **kwargs):
        result = original(self, *args, **kwargs)
        try:
            _emit(command, author_emitted=False, **describe(self, result, args, kwargs))
        except Exception as exc:                    # the author's fit stands; only its record is missing, and the transcript says so
            _dropped_line(command, type(exc).__name__)   # the kind only: a message may carry addresses that differ run to run
        return result

    fit.__wrapped__ = original
    cls.fit = fit


def _patch_statsmodels_linear(module):
    _wrap_fit(module.RegressionModel, "statsmodels.regression.linear_model.RegressionModel.fit", lambda m, r, a, k: _statsmodels_record(m, r))


def _patch_statsmodels_discrete(module):
    for name in ("Logit", "Probit", "Poisson", "MNLogit", "NegativeBinomial"):
        cls = getattr(module, name, None)
        if cls is not None and "fit" in vars(cls):
            _wrap_fit(cls, "statsmodels.discrete.discrete_model.%s.fit" % name, lambda m, r, a, k: _statsmodels_record(m, r))


def _patch_statsmodels_glm(module):
    _wrap_fit(module.GLM, "statsmodels.genmod.generalized_linear_model.GLM.fit", lambda m, r, a, k: _statsmodels_record(m, r))


def _patch_sklearn_linear(module):
    _wrap_fit(module.LinearRegression, "sklearn.linear_model.LinearRegression.fit", _sklearn_record)


# ---- duty 9: the service recording (paper S3.2; constants.json spot_check) -----------------------------
# With a recording in the tree (the closure runs, the certified run, a re-execution), every request
# the code sends through the listed web libraries (requests, httpx, urllib.request) is answered
# from it, matched by method, address and body, repeated requests in recorded order; a request the
# recording does not hold fails the step. With CERTIFIED_RECORD=1 (certify record) the requests go
# live and are appended, credentials removed, to the file CERTIFIED_RECORDING names. Otherwise the
# libraries are left untouched.

_RECORDING_FILE = ".certified/service-recording.jsonl"
_CREDENTIAL_HEADERS = ("authorization", "x-api-key", "api-key", "cookie", "proxy-authorization", "x-auth-token", "set-cookie")
_WIRE_HEADERS = ("content-encoding", "content-length", "transfer-encoding")      # describe the wire, not the body stored
_SERVICE_KEYS = ("model", "model_version", "version", "system_fingerprint")
_RECORDING = _os.environ.get("CERTIFIED_RECORD") == "1"
_RECORDING_PATH = _os.environ.get("CERTIFIED_RECORDING") or _RECORDING_FILE


class _Recording:
    """The recorded calls by method, address and body; repeated identical requests are answered in recorded order."""

    def __init__(self, text):
        self.queues = {}
        for line in text.split("\n"):
            if not line.strip():
                continue
            record = _json.loads(line)
            key = (record["method"].upper(), record["url"], _base64.b64decode(record.get("request_body") or ""))
            self.queues.setdefault(key, []).append(record)

    def answer(self, method, url, body):
        queue = self.queues.get((method.upper(), url, body or b""))
        if not queue:
            raise RuntimeError("certified_capture: the service recording holds no answer for %s %s (a body of %d bytes); "
                               "record the run again with `certify record`" % (method.upper(), url, len(body or b"")))
        record = queue.pop(0)
        return int(record["status"]), dict(record.get("response_headers") or {}), _base64.b64decode(record.get("response_body") or "")


def _load_recording():
    if _RECORDING or not _os.path.isfile(_RECORDING_FILE):
        return None
    with open(_RECORDING_FILE, "r", encoding="utf-8") as handle:
        return _Recording(handle.read())


_REPLAY = _load_recording()


def _service_of(body):
    """The model name, version and settings a JSON response reports, when it does."""
    try:
        parsed = _json.loads(body.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return None
    if not isinstance(parsed, dict):
        return None
    found = dict((key, parsed[key]) for key in _SERVICE_KEYS if key in parsed)
    return found or None


def _clean_headers(headers, drop):
    return dict((str(key), str(value)) for key, value in dict(headers).items() if str(key).lower() not in drop)


def _body_bytes(body):
    if isinstance(body, str):
        return body.encode("utf-8")
    if isinstance(body, (bytes, bytearray)):
        return bytes(body)
    return None                                   # a streamed body is neither matched nor recorded


def _record_call(method, url, request_headers, request_body, status, response_headers, response_body):
    record = {"method": method.upper(), "url": url, "request_headers": _clean_headers(request_headers, _CREDENTIAL_HEADERS),
              "request_body": _base64.b64encode(request_body or b"").decode("ascii"), "status": int(status),
              "response_headers": _clean_headers(response_headers, _CREDENTIAL_HEADERS + _WIRE_HEADERS),
              "response_body": _base64.b64encode(response_body).decode("ascii"), "service": _service_of(response_body)}
    folder = _os.path.dirname(_RECORDING_PATH)
    if folder:
        _os.makedirs(folder, exist_ok=True)
    with open(_RECORDING_PATH, "a", encoding="utf-8") as handle:
        handle.write(_json.dumps(record, sort_keys=True, ensure_ascii=True) + "\n")


def _patch_requests_adapters(module):
    if _REPLAY is None and not _RECORDING:
        return
    original_send = module.HTTPAdapter.send

    def send(self, request, *args, **kwargs):
        body = _body_bytes(request.body)
        if _REPLAY is not None:
            status, headers, content = _REPLAY.answer(request.method, request.url, body)
            response = module.Response()
            response.status_code = status
            response.headers = module.CaseInsensitiveDict(headers)
            response.encoding = module.get_encoding_from_headers(response.headers)
            response.raw = _io.BytesIO(content)
            response._content = content
            response._content_consumed = True
            response.reason = "recorded"
            response.url = request.url
            response.request = request
            response.connection = self
            return response
        response = original_send(self, request, *args, **kwargs)
        _record_call(request.method, request.url, request.headers, body, response.status_code, response.headers, response.content)
        return response

    module.HTTPAdapter.send = send


def _patch_httpx(module):
    if _REPLAY is None and not _RECORDING:
        return
    original = module.HTTPTransport.handle_request
    original_async = module.AsyncHTTPTransport.handle_async_request

    def handle_request(self, request):
        body = request.read()
        if _REPLAY is not None:
            status, headers, content = _REPLAY.answer(request.method, str(request.url), body)
            return module.Response(status, headers=headers, content=content, request=request)
        response = original(self, request)
        response.read()
        _record_call(request.method, str(request.url), request.headers, body, response.status_code, response.headers, response.content)
        return response

    async def handle_async_request(self, request):
        body = await request.aread()
        if _REPLAY is not None:
            status, headers, content = _REPLAY.answer(request.method, str(request.url), body)
            return module.Response(status, headers=headers, content=content, request=request)
        response = await original_async(self, request)
        await response.aread()
        _record_call(request.method, str(request.url), request.headers, body, response.status_code, response.headers, response.content)
        return response

    module.HTTPTransport.handle_request = handle_request
    module.AsyncHTTPTransport.handle_async_request = handle_async_request


def _patch_urllib_request(module):
    if _REPLAY is None and not _RECORDING:
        return
    original_open = module.OpenerDirector.open

    def headers_of(mapping):
        message = _email_message.Message()
        for key, value in dict(mapping).items():
            message[key] = value
        return message

    def open(self, fullurl, data=None, timeout=module.socket._GLOBAL_DEFAULT_TIMEOUT):
        if isinstance(fullurl, str):                    # as urllib's own open builds the request
            request = module.Request(fullurl, data)
        else:
            request = fullurl
            if data is not None:
                request.data = data
        url, method, body = request.full_url, request.get_method(), _body_bytes(request.data)
        web = url.startswith(("http://", "https://"))
        if _REPLAY is not None and web:
            status, headers, content = _REPLAY.answer(method, url, body)
            if status >= 400:
                raise module.HTTPError(url, status, "recorded", headers_of(headers), _io.BytesIO(content))
            return module.addinfourl(_io.BytesIO(content), headers_of(headers), url, status)
        try:
            response = original_open(self, request, None, timeout)
        except module.HTTPError as error:
            if not web:
                raise
            content = error.read()
            _record_call(method, url, dict(request.header_items()), body, error.code, dict(error.headers.items()), content)
            raise module.HTTPError(url, error.code, error.reason, error.headers, _io.BytesIO(content)) from None
        if not web:
            return response
        content = response.read()
        _record_call(method, url, dict(request.header_items()), body, response.status, dict(response.headers.items()), content)
        return module.addinfourl(_io.BytesIO(content), response.headers, response.url, response.status)

    module.OpenerDirector.open = open


_PATCHES = {
    "numpy.random": _patch_numpy_random,
    "torch": _patch_torch,
    "statsmodels.regression.linear_model": _patch_statsmodels_linear,
    "statsmodels.discrete.discrete_model": _patch_statsmodels_discrete,
    "statsmodels.genmod.generalized_linear_model": _patch_statsmodels_glm,
    "sklearn.linear_model._base": _patch_sklearn_linear,
    "requests.adapters": _patch_requests_adapters,
    "httpx": _patch_httpx,
    "urllib.request": _patch_urllib_request,
}


class _PatchingLoader(_abc.Loader):
    def __init__(self, loader, patch):
        self._loader, self._patch = loader, patch

    def create_module(self, spec):
        return self._loader.create_module(spec)

    def exec_module(self, module):
        self._loader.exec_module(module)
        self._patch(module)


class _PatchingFinder(_abc.MetaPathFinder):
    """Wraps the loader of each module on the list so the patch runs right after it loads."""

    def __init__(self):
        self._searching = set()

    def find_spec(self, fullname, path=None, target=None):
        if fullname not in _PATCHES or fullname in self._searching or fullname in _sys.modules:
            return None
        self._searching.add(fullname)
        try:
            spec = _util.find_spec(fullname)
        finally:
            self._searching.discard(fullname)
        if spec is None or spec.loader is None:
            return None
        spec.loader = _PatchingLoader(spec.loader, _PATCHES[fullname])
        return spec


# ---- duty 10 (loading-line.md, 2026-10-19, DRAFT): what this process loaded, recorded when it ends --------

def _record_loaded():
    """One line [language, name, version, path, priority] per add-on module this process had loaded,
    appended to the file CERTIFIED_LOADED names (outside the tree); the standard library, the
    capture code and the startup hook are left out. Closing refuses a library loaded from outside
    the deposited files. Nothing is recorded without the setting."""
    target = _os.environ.get("CERTIFIED_LOADED")
    if not target:
        return
    # the standard library's folders are the base interpreter's (inside a virtual environment the
    # platform folder would otherwise be the environment's own, which holds its site-packages)
    base = {"base": _sys.base_prefix, "platbase": _sys.base_exec_prefix, "installed_base": _sys.base_prefix, "installed_platbase": _sys.base_exec_prefix}
    paths = _sysconfig.get_paths(vars=base)
    runtime = [paths[name] for name in ("stdlib", "platstdlib") if paths.get(name)]
    dlls = _os.path.join(_sys.base_prefix, "DLLs")      # Windows keeps the standard library's compiled modules here (2026-10-19)
    if _os.path.isdir(dlls):
        runtime.append(dlls)
    rows = []
    for name, module in list(_sys.modules.items()):
        if "." in name or name in _AT_START or name in ("__main__", "certified_capture", "sitecustomize", "usercustomize"):
            continue
        spec = getattr(module, "__spec__", None)
        origin = getattr(spec, "origin", None) if spec is not None else getattr(module, "__file__", None)
        if not isinstance(origin, str) or not _os.path.isabs(origin):
            continue
        parts = origin.split(_os.sep)
        add_on = "site-packages" in parts or "dist-packages" in parts            # an installed package, wherever its folder sits
        if not add_on and any(origin.startswith(root + _os.sep) for root in runtime):
            continue
        version = getattr(module, "__version__", None)
        rows.append(["python", name, version if isinstance(version, str) else None, origin, ""])
    try:
        with open(target, "a", encoding="utf-8") as handle:
            for row in rows:
                handle.write(_json.dumps(row) + "\n")
    except OSError:
        pass


_atexit.register(_record_loaded)


# ---- the loading line's duties, in order (loading-line.md) ---------------------------------------------

_original_random_seed(_S_I)
_random.seed = _masked_random_seed
_random.Random = _MaskedRandom
for _name, _patch in _PATCHES.items():
    if _name in _sys.modules:
        _patch(_sys.modules[_name])
_sys.meta_path.insert(0, _PatchingFinder())                  # numpy's generator is seated and masked at its first import (the same state the author's code sees;
                                                                # 2026-10-19: an import here made every run look as if it used numpy, loading-line.md duty 1)
_print(_framed("certified-seed-v1 %d" % _S_I))
_os.environ["CERTIFIED_DEPTH"] = str(_DEPTH + 1)               # the processes this one launches frame their lines as nested
