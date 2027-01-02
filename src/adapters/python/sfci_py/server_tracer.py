"""
Python server-side request, boot, background, mutator, cache, and DB tracer.

Designed for zero-app-edit auto-installation via `bootstrap/sitecustomize.py` when
`SFCI_TRACE_MODE=record`. Emits lock-free PID-scoped NDJSON TraceSpan files under
`SFCI_TRACE_COLLECTOR_DIR/<pid>.ndjson` consumable by `TraceCollectorPort` and
`mergeDistributedTraces`, plus verified PID+nonce `server_boot` handshakes for
`strace_tracer.py` taint release.
"""
from __future__ import annotations

import asyncio
import atexit
import builtins
import concurrent.futures
import contextvars
import functools
import http.client
import http.server
import importlib
import json
import os
import secrets
import signal
import socket
import sys
import sysconfig
import threading
import time
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .runner import (
    IGNORED_ENV_KEYS,
    IGNORED_ENV_PREFIXES,
    RUNTIME_ENV_KEYS,
    RUNTIME_ENV_PREFIXES,
    SecretEnvProvenance,
    _find_class_qualnames,
    _find_state_mutator_qualnames,
    _is_excluded_rel,
    _is_sfci_py_file,
    get_git_root,
    is_secret_env_key,
)
from .sql_parser import (
    install_pg_hooks,
    install_sqlite_hooks,
    is_in_hooked_db_connect,
    try_hook_pg_module,
    uninstall_pg_hooks,
    uninstall_sqlite_hooks,
)

# ---------------------------------------------------------------------------
# Constants & Header / Query Stripping Helpers
# ---------------------------------------------------------------------------

SFCI_TEST_ID_HEADER = "x-sfci-test-id"
SFCI_REQ_ID_HEADER = "x-sfci-req-id"
SFCI_QUERY_TID = "__sfci_tid"
SFCI_QUERY_RID = "__sfci_rid"
SFCI_FLUSH_PATH = "/__sfci_flush"

_SFCI_HEADERS_LOWER = frozenset({SFCI_TEST_ID_HEADER, SFCI_REQ_ID_HEADER})


def strip_sfci_query_string(query_string: str) -> tuple[str, str | None, str | None]:
    """Strip __sfci_tid and __sfci_rid from a query string; return (clean_qs, tid, rid)."""
    if not query_string or (SFCI_QUERY_TID not in query_string and SFCI_QUERY_RID not in query_string):
        return query_string, None, None
    tid: str | None = None
    rid: str | None = None
    kept: list[tuple[str, str]] = []
    for k, v in urllib.parse.parse_qsl(query_string, keep_blank_values=True):
        if k == SFCI_QUERY_TID:
            tid = v
        elif k == SFCI_QUERY_RID:
            rid = v
        else:
            kept.append((k, v))
    return urllib.parse.urlencode(kept, doseq=True), tid, rid


def strip_sfci_path_query(raw_path: str) -> tuple[str, str | None, str | None]:
    """Strip __sfci_tid and __sfci_rid from a URL path+query string."""
    if "?" not in raw_path:
        return raw_path, None, None
    path_part, qs = raw_path.split("?", 1)
    clean_qs, tid, rid = strip_sfci_query_string(qs)
    if tid is None and rid is None:
        return raw_path, None, None
    return (f"{path_part}?{clean_qs}" if clean_qs else path_part), tid, rid


def _parse_cors_requested_headers(header_val: str) -> tuple[list[str], list[str]]:
    """Split Access-Control-Request-Headers into (sfci_headers, remaining_headers)."""
    sfci_hdrs: list[str] = []
    other_hdrs: list[str] = []
    for part in header_val.split(","):
        cleaned = part.strip()
        if not cleaned:
            continue
        if cleaned.lower() in _SFCI_HEADERS_LOWER:
            sfci_hdrs.append(cleaned)
        else:
            other_hdrs.append(cleaned)
    return sfci_hdrs, other_hdrs


def _merge_allow_headers(existing: str | None, sfci_hdrs: list[str]) -> str:
    if not existing:
        return ", ".join(sfci_hdrs)
    if existing.strip() == "*":
        return existing
    present = {h.strip().lower() for h in existing.split(",") if h.strip()}
    additions = [h for h in sfci_hdrs if h.lower() not in present]
    if not additions:
        return existing
    return f"{existing}, {', '.join(additions)}"


# SecretEnvProvenance & parse_hmac_tracked_env_keys imported from .runner (single source of truth).


# ---------------------------------------------------------------------------
# Per-Request / Boot / Background Span Buckets
# ---------------------------------------------------------------------------


def _new_dep_frame() -> dict[str, Any]:
    return {
        "funcs": set(),
        "modules": set(),
        "assets": set(),
        "dirs": set(),
        "env": set(),
        "db_reads": set(),
        "db_writes": set(),
        "mutates": set(),
        "unskippable": False,
        "unskippable_reason": None,
    }


def _merge_dep_frame(dst: dict[str, Any], src: dict[str, Any]) -> None:
    for field_name in ("funcs", "modules", "assets", "dirs", "env", "db_reads", "db_writes", "mutates"):
        dst[field_name].update(src[field_name])
    if src["unskippable"]:
        dst["unskippable"] = True
        if dst["unskippable_reason"] is None and src["unskippable_reason"] is not None:
            dst["unskippable_reason"] = src["unskippable_reason"]


@dataclass
class RequestSpanState:
    req_id: str | None
    test_token: str | None
    host: str | None
    port: int | None
    started_at_ms: int
    url_path: str = ""
    funcs: set[tuple[str, str]] = field(default_factory=set)
    modules: set[str] = field(default_factory=set)
    assets: set[str] = field(default_factory=set)
    env_keys: set[str] = field(default_factory=set)
    dir_reads: set[str] = field(default_factory=set)
    db_reads: set[str] = field(default_factory=set)
    db_writes: set[str] = field(default_factory=set)
    mutates: set[str] = field(default_factory=set)
    mutates_state: bool = False
    unskippable: bool = False
    unskippable_reason: str | None = None
    finished: bool = False
    dep_frame_stack: list[dict[str, Any]] = field(default_factory=list)
    lock: threading.Lock = field(default_factory=threading.Lock)

    def add_func(self, rel: str, qual: str) -> None:
        with self.lock:
            self.funcs.add((rel, qual))
            self.modules.add(rel)
            for frame in self.dep_frame_stack:
                frame["funcs"].add((rel, qual))
                frame["modules"].add(rel)

    def add_asset(self, rel: str) -> None:
        with self.lock:
            self.assets.add(rel)
            for frame in self.dep_frame_stack:
                frame["assets"].add(rel)

    def add_dir(self, rel: str) -> None:
        with self.lock:
            self.dir_reads.add(rel)
            for frame in self.dep_frame_stack:
                frame["dirs"].add(rel)

    def add_env(self, key: str) -> None:
        with self.lock:
            self.env_keys.add(key)
            for frame in self.dep_frame_stack:
                frame["env"].add(key)

    def add_db_read(self, ref: str) -> None:
        with self.lock:
            self.db_reads.add(ref)
            for frame in self.dep_frame_stack:
                frame["db_reads"].add(ref)

    def add_db_write(self, ref: str) -> None:
        with self.lock:
            self.db_writes.add(ref)
            self.mutates_state = True
            for frame in self.dep_frame_stack:
                frame["db_writes"].add(ref)

    def add_mutate(self, key: str) -> None:
        with self.lock:
            self.mutates.add(key)
            self.mutates_state = True
            for frame in self.dep_frame_stack:
                frame["mutates"].add(key)

    def mark_unskippable(self, reason: str) -> None:
        with self.lock:
            self.unskippable = True
            if self.unskippable_reason is None:
                self.unskippable_reason = reason
            for frame in self.dep_frame_stack:
                frame["unskippable"] = True
                if frame["unskippable_reason"] is None:
                    frame["unskippable_reason"] = reason

    def merge_frame(self, frame: dict[str, Any]) -> None:
        with self.lock:
            self.funcs.update(frame["funcs"])
            self.modules.update(frame["modules"])
            self.assets.update(frame["assets"])
            self.dir_reads.update(frame["dirs"])
            self.env_keys.update(frame["env"])
            self.db_reads.update(frame["db_reads"])
            self.db_writes.update(frame["db_writes"])
            self.mutates.update(frame["mutates"])
            if frame["db_writes"] or frame["mutates"]:
                self.mutates_state = True
            if frame["unskippable"]:
                self.unskippable = True
                if self.unskippable_reason is None:
                    self.unskippable_reason = frame["unskippable_reason"]
            for parent in self.dep_frame_stack:
                _merge_dep_frame(parent, frame)

    def to_edges_dict(self) -> dict[str, Any]:
        with self.lock:
            out: dict[str, Any] = {}
            if self.modules:
                out["modules"] = sorted(self.modules)
            if self.funcs:
                out["functions"] = sorted(f"{r}::{q}" for r, q in self.funcs)
            if self.assets:
                out["assets"] = sorted(self.assets)
            if self.env_keys:
                out["envKeys"] = sorted(self.env_keys)
            if self.dir_reads:
                out["dirReads"] = sorted(self.dir_reads)
            if self.db_reads:
                out["dbReads"] = sorted(self.db_reads)
            if self.db_writes:
                out["dbWrites"] = sorted(self.db_writes)
            if self.mutates:
                out["mutates"] = sorted(self.mutates)
            if self.unskippable:
                out["unskippable"] = True
                if self.unskippable_reason is not None:
                    out["unskippableReason"] = self.unskippable_reason
            return out


_CURRENT_REQUEST_CTX: contextvars.ContextVar[RequestSpanState | None] = contextvars.ContextVar(
    "sfci_server_request_ctx", default=None
)

_ACTIVE_SERVER_TRACER: ServerTracer | None = None
_SERVER_AUDIT_INSTALLED = False
_MAIN_THREAD_IDENT = threading.main_thread().ident
_SERVER_AUDIT_EVENTS = frozenset(
    {
        "open",
        "os.listdir",
        "os.scandir",
        "socket.connect",
        "subprocess.Popen",
        "os.system",
        "os.posix_spawn",
        "os.fork",
        "os.forkpty",
    }
)


def _server_audit_hook(event: str, args: tuple[Any, ...]) -> None:
    if event not in _SERVER_AUDIT_EVENTS:
        return
    tracer = _ACTIVE_SERVER_TRACER
    if tracer is not None and tracer._active:
        if tracer.in_process and threading.get_ident() == _MAIN_THREAD_IDENT and _CURRENT_REQUEST_CTX.get() is None:
            return
        tracer._on_audit(event, args)


def _acquire_server_tool_id() -> int:
    for tid in (4, 5, 3, 2, 1, 0):
        if sys.monitoring.get_tool(tid) is None:
            try:
                sys.monitoring.use_tool_id(tid, "sfci-server")
                return tid
            except ValueError:
                continue
    raise RuntimeError("No free sys.monitoring tool_id available for sfci server_tracer")


def _now_ms() -> int:
    return int(time.time() * 1000)


# ---------------------------------------------------------------------------
# ServerTracer
# ---------------------------------------------------------------------------


class ServerTracer:
    """Concurrent-safe Python server tracer for ASGI, WSGI, http.server, and aiohttp."""

    def __init__(
        self,
        repo_root: Path | None = None,
        collector_dir: Path | None = None,
        nonce: str | None = None,
        in_process: bool = False,
        is_internal_port: Any = None,
    ) -> None:
        self.in_process = in_process
        self._internal_port_check = is_internal_port
        env_git_root = os.environ.get("SFCI_GIT_ROOT")
        env_repo_root = os.environ.get("SFCI_REPO_ROOT")
        if repo_root is not None:
            self.repo_root = repo_root.resolve()
        elif env_git_root and Path(env_git_root).is_dir():
            self.repo_root = Path(env_git_root).resolve()
        else:
            base = Path(env_repo_root) if env_repo_root else Path.cwd()
            self.repo_root = get_git_root(base).resolve()
        self.root_str = str(self.repo_root)

        cdir_env = os.environ.get("SFCI_TRACE_COLLECTOR_DIR")
        self.collector_dir: Path | None = (
            collector_dir.resolve()
            if collector_dir is not None
            else (Path(cdir_env).resolve() if cdir_env else None)
        )
        self.pid = os.getpid()
        self.nonce = nonce or os.environ.get("SFCI_TRACE_NONCE") or secrets.token_hex(12)
        self.server_id = f"py-{self.pid}-{self.nonce[:8]}"
        self.ndjson_path: Path | None = (
            (self.collector_dir / f"{self.pid}.ndjson") if self.collector_dir is not None else None
        )
        self.client_requests_path: Path | None = (
            (self.collector_dir / f"{self.pid}.client_requests.ndjson")
            if self.collector_dir is not None
            else None
        )
        self._is_server = False
        self.client_requests: list[dict[str, Any]] = []
        self._client_req_seq = 0
        self._ndjson_fh: Any = None
        self._client_req_fh: Any = None

        self._active = False
        self._installed = False
        self._env_hooks_installed = False
        self._in_process_deferred = False
        self._in_hook = threading.local()
        self._tool_id: int | None = None
        self._write_lock = threading.RLock()
        self._state_lock = threading.RLock()

        self._filename_cache: dict[str, str | None] = {}
        self._non_repo_prefixes: tuple[str, ...] = self._build_non_repo_prefixes()
        try:
            self._stdlib_os_path = str((Path(sysconfig.get_path("stdlib")) / "os.py").resolve())
        except Exception:
            self._stdlib_os_path = ""
        self._orig_inherited_hooks: list[tuple[Any, str]] = []
        self._class_qualnames_cache: dict[str, set[str]] = {}
        self._mutator_cache: dict[str, set[str]] = {}
        self._module_mutator_edges: dict[str, dict[str, Any]] = {}
        self._lru_dep_cache: dict[tuple[int, Any], dict[str, Any]] = {}
        self._cached_prop_dep_cache: dict[tuple[int, int], dict[str, Any]] = {}

        # RAM-cached static asset provenance map: url_path -> repo_rel_path
        self.static_provenance: dict[str, str] = {}

        # Strict secret-env provenance tracker
        self.secret_provenance = SecretEnvProvenance()

        # Bound endpoints observed on this server process
        self._endpoints: set[tuple[str, int]] = set()
        self._bound_sock_addrs: set[tuple[Any, ...]] = set()

        # Boot span (accumulates everything before request #1)
        self._boot_started_ms = _now_ms()
        self._boot_state = RequestSpanState(
            req_id=None,
            test_token=None,
            host=None,
            port=None,
            started_at_ms=self._boot_started_ms,
        )
        self._boot_emitted = False

        # Post-boot context-less background activity buffer
        self._bg_state = RequestSpanState(
            req_id=None,
            test_token=None,
            host=None,
            port=None,
            started_at_ms=_now_ms(),
        )
        self._bg_has_repo_code = False
        self._bg_dirty = False

        # In-memory copy of emitted spans (useful for in-process testing)
        self.emitted_spans: list[dict[str, Any]] = []

        self._orig_hooks: dict[str, Any] = {}
        self._added_attrs: list[tuple[Any, str]] = []
        self._hooked_frameworks: set[str] = set()
        self._prev_sigterm_handler: Any = None
        self._sigterm_handler: Any = None
        self._sigterm_flush_active = False

    # ------------------------------------------------------------------
    # Path & Code Resolution
    # ------------------------------------------------------------------

    def _rel_code_filename(self, co_filename: str) -> str | None:
        if co_filename in self._filename_cache:
            return self._filename_cache[co_filename]
        rel: str | None = None
        if co_filename and not co_filename.startswith("<"):
            try:
                t_str = os.path.realpath(co_filename)
                if t_str == self.root_str:
                    rel = "."
                elif t_str.startswith(self.root_str + os.sep):
                    cand = t_str[len(self.root_str) + 1 :].replace("\\", "/")
                    if not _is_excluded_rel(cand, self.repo_root):
                        rel = cand
            except OSError:
                rel = None
        self._filename_cache[co_filename] = rel
        return rel

    def _build_non_repo_prefixes(self) -> tuple[str, ...]:
        raw_cands = {
            "/usr",
            "/lib",
            "/lib64",
            "/etc",
            "/proc",
            "/sys",
            sys.prefix,
            sys.base_prefix,
        }
        prefixes: set[str] = set()
        root_sep = self.root_str + os.sep
        for c in raw_cands:
            if not c:
                continue
            for variant in (c, os.path.realpath(c)):
                if not variant or not variant.startswith(os.sep):
                    continue
                p = variant.rstrip(os.sep) + os.sep
                if self.root_str == variant.rstrip(os.sep) or self.root_str.startswith(p) or p.startswith(root_sep):
                    continue
                prefixes.add(p)
        return tuple(sorted(prefixes))

    def _rel_path(self, p: Path, *, resolve_symlinks: bool = True) -> str | None:
        try:
            raw_s = os.fspath(p)
            if raw_s.startswith(self._non_repo_prefixes) and ".." not in raw_s:
                return None
            if resolve_symlinks:
                target = p.resolve()
            else:
                target = Path(os.path.normpath(str(p if p.is_absolute() else (Path.cwd() / p))))
            t_str = str(target)
            if t_str == self.root_str:
                return "."
            if t_str.startswith(self.root_str + os.sep):
                rel = t_str[len(self.root_str) + 1 :].replace("\\", "/")
                if not _is_excluded_rel(rel, self.repo_root):
                    return rel
        except OSError:
            pass
        return None

    def _get_class_qualnames(self, rel: str) -> set[str]:
        cached = self._class_qualnames_cache.get(rel)
        if cached is not None:
            return cached
        found = _find_class_qualnames(self.repo_root / rel)
        self._class_qualnames_cache[rel] = found
        return found

    def _get_mutator_qualnames(self, rel: str) -> set[str]:
        cached = self._mutator_cache.get(rel)
        if cached is not None:
            return cached
        found = _find_state_mutator_qualnames(self.repo_root / rel)
        self._mutator_cache[rel] = found
        return found

    def _normalize_py_qualname(self, rel: str, qualname: str) -> str:
        q = qualname
        anon_suffixes = (
            ".<locals>.<genexpr>",
            ".<locals>.<lambda>",
            ".<locals>.<listcomp>",
            ".<locals>.<dictcomp>",
            ".<locals>.<setcomp>",
        )
        changed = True
        while changed:
            changed = False
            for suf in anon_suffixes:
                if q.endswith(suf):
                    q = q[: -len(suf)]
                    changed = True
        if q in ("<genexpr>", "<lambda>", "<listcomp>", "<dictcomp>", "<setcomp>", ""):
            return "<module>"
        if q in self._get_class_qualnames(rel):
            if ".<locals>." in q:
                return q.rsplit(".<locals>.", 1)[0]
            return "<module>"
        return q

    def _direct_caller_is_repo_code(self) -> bool:
        try:
            f = sys._getframe(1)
        except ValueError:
            return False
        this_file = __file__
        depth = 0
        while f is not None and depth < 40:
            fn = f.f_code.co_filename
            depth += 1
            if fn != this_file and not _is_sfci_py_file(fn):
                return self._rel_code_filename(fn) is not None
            f = f.f_back
        return False

    def _env_write_caller_is_repo_code(self) -> bool:
        """True when an os.environ write originates in repo code (including via monkeypatch/mock)."""
        try:
            f = sys._getframe(1)
        except ValueError:
            return False
        this_file = __file__
        depth = 0
        while f is not None and depth < 40:
            fn = f.f_code.co_filename
            depth += 1
            if fn == this_file or _is_sfci_py_file(fn):
                f = f.f_back
                continue
            norm = fn.replace("\\", "/")
            if (
                norm.endswith("/os.py")
                or "/_pytest/monkeypatch.py" in norm
                or norm.endswith("/unittest/mock.py")
                or "/_collections_abc.py" in norm
            ):
                f = f.f_back
                continue
            return self._rel_code_filename(fn) is not None
        return False

    def _full_env_caller_is_repo_code(self) -> bool:
        try:
            f = sys._getframe(1)
        except ValueError:
            return False
        this_file = __file__
        environ_impl = self._stdlib_os_path
        depth = 0
        while f is not None and depth < 40:
            fn = f.f_code.co_filename
            depth += 1
            if fn == this_file or _is_sfci_py_file(fn):
                f = f.f_back
                continue
            if fn == "<frozen _collections_abc>" or fn.replace("\\", "/").endswith("/_collections_abc.py"):
                f = f.f_back
                continue
            if fn.startswith("<frozen"):
                return False
            try:
                resolved = str(Path(fn).resolve())
            except OSError:
                return False
            if resolved == environ_impl:
                f = f.f_back
                continue
            return self._rel_code_filename(fn) is not None
        return False

    def _record_full_env_read(self) -> None:
        if self._active and not self._should_ignore_activity() and self._full_env_caller_is_repo_code():
            bucket, mode = self._current_bucket()
            self._record_stack_repo_frames_and_activate(bucket, mode)
            bucket.mark_unskippable("full-env")
            if mode == "background":
                self._bg_dirty = True

    def _record_stack_repo_frames_and_activate(self, bucket: RequestSpanState, mode: str) -> None:
        """Capture current repo call stack and activate sys.monitoring on first non-main-thread repo activity."""
        if not self._in_process_deferred:
            return
        found_repo = False
        try:
            f = sys._getframe(2)
        except ValueError:
            return
        depth = 0
        while f is not None and depth < 40:
            code = f.f_code
            depth += 1
            rel = self._rel_code_filename(code.co_filename)
            if rel is not None:
                found_repo = True
                if rel.endswith(".py"):
                    norm_qual = self._normalize_py_qualname(rel, code.co_qualname)
                    bucket.add_func(rel, norm_qual)
                    if mode == "background":
                        self._bg_has_repo_code = True
                        self._bg_dirty = True
                        if norm_qual in self._get_mutator_qualnames(rel):
                            bucket.add_mutate(f"py-mod:{rel}")
                elif rel != ".":
                    bucket.add_asset(rel)
                    if mode == "background":
                        self._bg_has_repo_code = True
                        self._bg_dirty = True
            f = f.f_back
        if found_repo:
            self._ensure_in_process_activated()

    def _is_loader_open(self) -> bool:
        try:
            f = sys._getframe(1)
        except ValueError:
            return True
        depth = 0
        while f is not None and depth < 14:
            fn = f.f_code.co_filename
            if fn == __file__:
                f = f.f_back
                continue
            if self._rel_code_filename(fn) is not None:
                return False
            if (
                "importlib" in fn
                or fn.startswith("<frozen ")
                or "sfci_py" in fn
                or fn.endswith(("linecache.py", "traceback.py", "tokenize.py", "inspect.py"))
            ):
                return True
            f = f.f_back
            depth += 1
        return True

    # ------------------------------------------------------------------
    # Active Target Bucket (Request vs Boot vs Background)
    # ------------------------------------------------------------------

    def _has_active_request(self) -> bool:
        ctx = _CURRENT_REQUEST_CTX.get()
        return ctx is not None and not ctx.finished

    def _should_ignore_activity(self) -> bool:
        """In in-process pytest mode ignore main-thread work outside an HTTP request.

        Without this gate, pytest's own test/collection code on the main thread
        would be attributed to server_boot or a background frame, smearing test
        code into server spans and falsely tainting requests as background-worker.
        """
        if not self.in_process:
            return False
        if threading.get_ident() != _MAIN_THREAD_IDENT:
            return False
        return not self._has_active_request()

    def _current_bucket(self) -> tuple[RequestSpanState, str]:
        """Return (active_state, mode) where mode is 'request', 'boot', or 'background'."""
        ctx = _CURRENT_REQUEST_CTX.get()
        if ctx is not None and not ctx.finished:
            return ctx, "request"
        if not self._boot_emitted:
            return self._boot_state, "boot"
        return self._bg_state, "background"

    # ------------------------------------------------------------------
    # NDJSON Span Emission
    # ------------------------------------------------------------------

    def _emit_span(self, span: dict[str, Any]) -> None:
        with self._write_lock:
            self.emitted_spans.append(span)
            if self.ndjson_path is not None:
                prev_hook = getattr(self._in_hook, "active", False)
                self._in_hook.active = True
                try:
                    if self._ndjson_fh is None or self._ndjson_fh.closed:
                        self.ndjson_path.parent.mkdir(parents=True, exist_ok=True)
                        self._ndjson_fh = open(self.ndjson_path, "a", encoding="utf-8")
                    line = json.dumps(span, separators=(",", ":")) + "\n"
                    self._ndjson_fh.write(line)
                    self._ndjson_fh.flush()
                finally:
                    self._in_hook.active = prev_hook

    def register_endpoint(self, host: str, port: int) -> None:
        if host and port > 0:
            with self._state_lock:
                self._endpoints.add((host, port))

    def ensure_boot_emitted(self, host: str | None = None, port: int | None = None) -> None:
        """Emit __server_boot__ span exactly once before request #1 (or on flush)."""
        if host and port:
            self.register_endpoint(host, port)
        with self._state_lock:
            if self._boot_emitted:
                return
            self._boot_emitted = True
            endpoints = [{"host": h, "port": p} for h, p in sorted(self._endpoints)]

        edges = self._boot_state.to_edges_dict()
        span: dict[str, Any] = {
            "kind": "server_boot",
            "serverId": self.server_id,
            "pid": self.pid,
            "nonce": self.nonce,
            "startedAtMs": self._boot_started_ms,
            "endedAtMs": _now_ms(),
            **edges,
        }
        if host:
            span["host"] = host
        elif endpoints:
            span["host"] = endpoints[0]["host"]
        if port:
            span["port"] = port
        elif endpoints:
            span["port"] = endpoints[0]["port"]
        if endpoints:
            span["endpoints"] = endpoints
        self._emit_span(span)

    def flush_background(self) -> None:
        """Flush any accumulated post-boot context-less repo activity as a background_frame span."""
        with self._state_lock:
            if not self._bg_dirty:
                return
            bg = self._bg_state
            has_repo = self._bg_has_repo_code
            self._bg_state = RequestSpanState(
                req_id=None,
                test_token=None,
                host=None,
                port=None,
                started_at_ms=_now_ms(),
            )
            self._bg_has_repo_code = False
            self._bg_dirty = False

        edges = bg.to_edges_dict()
        if not has_repo and not bg.mutates_state and not bg.unskippable and not edges:
            return
        span: dict[str, Any] = {
            "kind": "background_frame",
            "serverId": self.server_id,
            "hasRepoCode": has_repo,
            "mutatesState": bg.mutates_state,
            "startedAtMs": bg.started_at_ms,
            "endedAtMs": _now_ms(),
            **edges,
        }
        self._emit_span(span)

    def flush(self, *, force_boot: bool = False) -> None:
        """Synchronously flush boot + background spans to disk (invoked by HEAD /__sfci_flush).

        Only emits server_boot when this process actually acted as a server (listened on a
        socket, handled a request, or answered HEAD /__sfci_flush), never for plain scripts.
        """
        if self._is_server or (force_boot and not self.in_process):
            self.ensure_boot_emitted()
        self.flush_background()

    def _install_sigterm_flush(self) -> None:
        if self._sigterm_handler is not None:
            return
        if threading.current_thread() is not threading.main_thread():
            return
        sigterm = getattr(signal, "SIGTERM", None)
        if sigterm is None:
            return
        prev = signal.getsignal(sigterm)

        def _handler(signum: int, frame: Any) -> None:
            self._on_sigterm(signum, frame, prev)

        self._prev_sigterm_handler = signal.SIG_DFL if prev is None else prev
        self._sigterm_handler = _handler
        signal.signal(sigterm, _handler)

    def _on_sigterm(self, signum: int, frame: Any, prev: Any) -> None:
        if os.getpid() == self.pid and not self._sigterm_flush_active:
            self._sigterm_flush_active = True
            try:
                self.flush()
            except Exception:
                pass
            finally:
                self._sigterm_flush_active = False
        if callable(prev):
            prev(signum, frame)
        elif prev == signal.SIG_IGN:
            return
        else:
            signal.signal(signum, signal.SIG_DFL)
            os.kill(os.getpid(), signum)

    def _restore_sigterm_flush(self) -> None:
        if self._sigterm_handler is None:
            return
        if threading.current_thread() is not threading.main_thread():
            return
        handler = self._sigterm_handler
        prev = self._prev_sigterm_handler
        self._sigterm_handler = None
        self._prev_sigterm_handler = None
        sigterm = getattr(signal, "SIGTERM", None)
        if sigterm is None:
            return
        try:
            if signal.getsignal(sigterm) is handler:
                signal.signal(sigterm, signal.SIG_DFL if prev is None else prev)
        except (OSError, RuntimeError, ValueError):
            pass

    def _is_loopback_host(self, host: str) -> bool:
        h = host.strip().lower().strip("[]")
        return h in ("127.0.0.1", "localhost", "::1") or h.startswith("127.")

    def _is_internal_port(self, port: int) -> bool:
        fn = self._internal_port_check
        if fn is None:
            return False
        try:
            return bool(fn(int(port)))
        except Exception:
            return False

    def _next_client_req_id(self) -> str:
        with self._state_lock:
            self._client_req_seq += 1
            return f"srv-{self.pid}-{self._client_req_seq}"

    def _record_client_request(
        self,
        test_token: str,
        req_id: str,
        host: str,
        port: int,
        started_at_ms: int,
        ended_at_ms: int,
        finished: bool = True,
    ) -> None:
        rec = {
            "testToken": test_token,
            "reqId": req_id,
            "host": host,
            "port": int(port),
            "finished": finished,
            "startedAtMs": started_at_ms,
            "endedAtMs": ended_at_ms,
        }
        with self._write_lock:
            self.client_requests.append(rec)
            if self.client_requests_path is not None:
                prev_hook = getattr(self._in_hook, "active", False)
                self._in_hook.active = True
                try:
                    if self._client_req_fh is None or self._client_req_fh.closed:
                        self.client_requests_path.parent.mkdir(parents=True, exist_ok=True)
                        self._client_req_fh = open(self.client_requests_path, "a", encoding="utf-8")
                    self._client_req_fh.write(json.dumps(rec, separators=(",", ":")) + "\n")
                    self._client_req_fh.flush()
                finally:
                    self._in_hook.active = prev_hook

    # ------------------------------------------------------------------
    # Request Lifecycle
    # ------------------------------------------------------------------

    def begin_request(
        self,
        test_token: str | None,
        req_id: str | None,
        host: str | None = None,
        port: int | None = None,
        url_path: str = "",
    ) -> tuple[RequestSpanState, contextvars.Token[RequestSpanState | None]]:
        self._ensure_in_process_activated()
        self._is_server = True
        self.ensure_boot_emitted(host=host, port=port)
        state = RequestSpanState(
            req_id=req_id,
            test_token=test_token,
            host=host,
            port=port,
            started_at_ms=_now_ms(),
            url_path=url_path,
        )
        # Consume RAM-cached static asset provenance on repeated requests to the same URL
        if url_path:
            cached_asset = self.static_provenance.get(url_path)
            if cached_asset:
                state.add_asset(cached_asset)
        tok = _CURRENT_REQUEST_CTX.set(state)
        return state, tok

    def end_request(
        self,
        state: RequestSpanState,
        ctx_token: contextvars.Token[RequestSpanState | None] | None,
        completed: bool = True,
    ) -> None:
        with state.lock:
            if state.finished:
                return
            state.finished = True
        if ctx_token is not None:
            try:
                _CURRENT_REQUEST_CTX.reset(ctx_token)
            except (ValueError, RuntimeError):
                pass

        # Apply prior module mutator state for every module touched by this request,
        # and record any new module mutators executed during this request.
        with self._state_lock:
            touched_mods = set(state.modules)
            for mod in touched_mods:
                prior = self._module_mutator_edges.get(mod)
                if prior is not None:
                    state.merge_frame(prior)

            mutated_mods: set[str] = set()
            for rel, qual in list(state.funcs):
                if rel.endswith(".py") and qual in self._get_mutator_qualnames(rel):
                    mutated_mods.add(rel)

            if mutated_mods:
                req_frame = {
                    "funcs": set(state.funcs),
                    "modules": set(state.modules),
                    "assets": set(state.assets),
                    "dirs": set(state.dir_reads),
                    "env": set(state.env_keys),
                    "db_reads": set(state.db_reads),
                    "db_writes": set(state.db_writes),
                    "mutates": set(state.mutates),
                    "unskippable": state.unskippable,
                    "unskippable_reason": state.unskippable_reason,
                }
                for mod in mutated_mods:
                    state.add_mutate(f"py-mod:{mod}")
                    bucket = self._module_mutator_edges.setdefault(mod, _new_dep_frame())
                    _merge_dep_frame(bucket, req_frame)

        edges = state.to_edges_dict()
        span: dict[str, Any] = {
            "kind": "server_request",
            "serverId": self.server_id,
            "completed": completed,
            "startedAtMs": state.started_at_ms,
            "endedAtMs": _now_ms(),
            **edges,
        }
        if state.host:
            span["host"] = state.host
        if state.port:
            span["port"] = state.port
        if state.req_id:
            span["reqId"] = state.req_id
        if state.test_token:
            span["testToken"] = state.test_token
        if state.mutates_state:
            span["mutatesState"] = True
        self._emit_span(span)

    # ------------------------------------------------------------------
    # Event Handlers (sys.monitoring, audit, env, DB, templates, static)
    # ------------------------------------------------------------------

    def _on_py_event(self, code: Any, offset: int) -> Any:
        rel = self._rel_code_filename(code.co_filename)
        if rel is None:
            # Return DISABLE ONLY for stdlib / site-packages / non-repo code.
            return sys.monitoring.DISABLE
        if not self._active:
            return None
        if self._should_ignore_activity():
            return None

        bucket, mode = self._current_bucket()
        if rel.endswith(".py"):
            norm_qual = self._normalize_py_qualname(rel, code.co_qualname)
            bucket.add_func(rel, norm_qual)
            if mode == "background":
                self._bg_has_repo_code = True
                self._bg_dirty = True
                if norm_qual in self._get_mutator_qualnames(rel):
                    bucket.add_mutate(f"py-mod:{rel}")
        elif rel != ".":
            bucket.add_asset(rel)
            if mode == "background":
                self._bg_has_repo_code = True
                self._bg_dirty = True
        # NEVER return DISABLE for repo code and NEVER call restart_events() per request!
        return None

    def _on_audit(self, event: str, args: tuple[Any, ...]) -> None:
        if getattr(self._in_hook, "active", False):
            return
        self._in_hook.active = True
        try:
            self._on_audit_inner(event, args)
        finally:
            self._in_hook.active = False

    def _on_audit_inner(self, event: str, args: tuple[Any, ...]) -> None:
        if self._should_ignore_activity():
            return
        bucket, mode = self._current_bucket()
        if self._in_process_deferred:
            self._record_stack_repo_frames_and_activate(bucket, mode)
        if event == "open":
            path_arg = args[0] if args else None
            if isinstance(path_arg, (str, bytes, os.PathLike)):
                p_str = path_arg.decode("utf-8", "ignore") if isinstance(path_arg, bytes) else path_arg
                p = Path(p_str)
                for cand in (self._rel_path(p, resolve_symlinks=False), self._rel_path(p, resolve_symlinks=True)):
                    if not cand or cand == ".":
                        continue
                    if cand.endswith(".py"):
                        if not self._is_loader_open():
                            bucket.add_asset(cand)
                            if mode == "background":
                                self._bg_dirty = True
                    else:
                        bucket.add_asset(cand)
                        if mode == "background":
                            self._bg_dirty = True
        elif event in ("os.listdir", "os.scandir"):
            path_arg = args[0] if args and args[0] is not None else "."
            if isinstance(path_arg, (str, bytes, os.PathLike)):
                p_str = path_arg.decode("utf-8", "ignore") if isinstance(path_arg, bytes) else path_arg
                rel = self._rel_path(Path(p_str), resolve_symlinks=True)
                if rel and rel != ".":
                    bucket.add_dir(rel)
                    if mode == "background":
                        self._bg_dirty = True
        elif event == "socket.connect":
            if is_in_hooked_db_connect():
                return
            sock_arg = args[0] if args else None
            addr_arg = args[1] if len(args) > 1 else None
            family = getattr(sock_arg, "family", None)
            if family in (socket.AF_INET, socket.AF_INET6) and isinstance(addr_arg, tuple) and len(addr_arg) >= 2:
                host, port = str(addr_arg[0]), int(addr_arg[1])
                is_loopback = self._is_loopback_host(host)
                if is_loopback and self._is_internal_port(port):
                    return
                if (family, host, port) not in self._bound_sock_addrs:
                    # Emit unhooked socket_event (non-loopback marks unskippable immediately;
                    # loopback is reconciled against hooked DB drivers by mergeDistributedTraces).
                    if not is_loopback:
                        bucket.mark_unskippable("external-socket")
                        if mode == "background":
                            self._bg_dirty = True
                    self._on_socket_event(host, port, False, None)
        elif event in ("subprocess.Popen", "os.system", "os.posix_spawn", "os.fork", "os.forkpty"):
            bucket.mark_unskippable("subprocess")
            if mode == "background":
                self._bg_dirty = True

    def _record_env_read(self, key: Any, current_value: str | None) -> None:
        if not self._active:
            return
        if self._should_ignore_activity():
            return
        if isinstance(key, bytes):
            key = key.decode("utf-8", "surrogateescape")
        if not isinstance(key, str):
            return
        if key in IGNORED_ENV_KEYS or key.startswith(IGNORED_ENV_PREFIXES) or key.startswith("SFCI_TRACE_"):
            return
        if key in RUNTIME_ENV_KEYS or key.startswith(RUNTIME_ENV_PREFIXES):
            return
        bucket, mode = self._current_bucket()
        if self._in_process_deferred:
            self._record_stack_repo_frames_and_activate(bucket, mode)
        if is_secret_env_key(key):
            if not self._direct_caller_is_repo_code():
                return
            decision = self.secret_provenance.classify_secret_read(key, current_value)
            if decision == "exempt":
                return
            if decision == "hmac_tracked":
                bucket.add_env(key)
                if mode == "background":
                    self._bg_dirty = True
                return
            bucket.mark_unskippable("secret-env")
            if mode == "background":
                self._bg_dirty = True
            return
        bucket.add_env(key)
        if mode == "background":
            self._bg_dirty = True

    def _on_db_event(
        self,
        db_instance_id: str,
        operation: str,
        tables: list[str],
        reset_kind: str | None,
    ) -> None:
        if not self._active:
            return
        if self._should_ignore_activity():
            return
        bucket, mode = self._current_bucket()
        if self._in_process_deferred:
            self._record_stack_repo_frames_and_activate(bucket, mode)
        if operation == "read":
            for tbl in tables:
                bucket.add_db_read(f"{db_instance_id}::{tbl}")
        elif operation == "write":
            for tbl in tables:
                bucket.add_db_write(f"{db_instance_id}::{tbl}")
            if mode == "background":
                self._bg_dirty = True

        span: dict[str, Any] = {
            "kind": "db_event",
            "dbInstanceId": db_instance_id,
            "serverId": self.server_id,
            "operation": operation,
            "tables": sorted(set(tables)),
            "completedAtMs": _now_ms(),
        }
        if mode == "request":
            if bucket.test_token:
                span["testToken"] = bucket.test_token
            if bucket.req_id:
                span["reqId"] = bucket.req_id
        if reset_kind is not None:
            span["resetKind"] = reset_kind
        self._emit_span(span)

    def _on_socket_event(
        self,
        host: str,
        port: int,
        hooked_db_driver: bool,
        db_instance_id: str | None,
    ) -> None:
        if not self._active:
            return
        if self._should_ignore_activity():
            return
        if self._is_loopback_host(host) and self._is_internal_port(port):
            return
        bucket, mode = self._current_bucket()
        span: dict[str, Any] = {
            "kind": "socket_event",
            "serverId": self.server_id,
            "pid": self.pid,
            "host": host,
            "port": int(port),
            "hookedDbDriver": bool(hooked_db_driver),
        }
        if mode == "request" and bucket.test_token:
            span["testToken"] = bucket.test_token
        if db_instance_id:
            span["dbInstanceId"] = db_instance_id
        self._emit_span(span)

    def record_static_asset(self, file_path: str | os.PathLike[str], url_path: str | None = None) -> None:
        """Record a served static asset / template in the current request and provenance map."""
        if not self._active:
            return
        if self._should_ignore_activity():
            return
        rel = self._rel_path(Path(file_path), resolve_symlinks=True)
        if not rel or rel == ".":
            return
        bucket, mode = self._current_bucket()
        bucket.add_asset(rel)
        if mode == "background":
            self._bg_dirty = True
        eff_url = url_path or (bucket.url_path if mode == "request" else "")
        if eff_url:
            self.static_provenance[eff_url] = rel

    # ------------------------------------------------------------------
    # Framework Wrappers: ASGI, WSGI, http.server, aiohttp
    # ------------------------------------------------------------------

    def wrap_asgi_app(self, app: Any) -> Any:
        """Wrap an ASGI 3.0 application with sfci tracing, header/query stripping, CORS, and flush."""
        self._ensure_in_process_activated()
        if getattr(app, "_sfci_asgi_wrapped", False):
            return app
        tracer = self

        async def sfci_asgi_app(scope: dict[str, Any], receive: Any, send: Any) -> Any:
            scope_type = scope.get("type")
            if scope_type not in ("http", "websocket"):
                return await app(scope, receive, send)

            # Reuse active request context across nested wrappers (e.g. uvicorn + Starlette)
            existing_ctx = _CURRENT_REQUEST_CTX.get()
            if existing_ctx is not None and not existing_ctx.finished:
                return await app(scope, receive, send)

            path = scope.get("path", "")
            method = str(scope.get("method", "")).upper()

            # 1. Synchronous HEAD /__sfci_flush -> 204
            if scope_type == "http" and method == "HEAD" and path == SFCI_FLUSH_PATH:
                tracer._is_server = True
                tracer.flush(force_boot=True)
                await send({"type": "http.response.start", "status": 204, "headers": []})
                await send({"type": "http.response.body", "body": b""})
                return

            server_info = scope.get("server")
            host = str(server_info[0]) if isinstance(server_info, (list, tuple)) and len(server_info) >= 1 and server_info[0] else None
            port = int(server_info[1]) if isinstance(server_info, (list, tuple)) and len(server_info) >= 2 and server_info[1] else None

            # 2. Extract and strip X-SFCI-Test-Id / X-SFCI-Req-Id headers
            raw_headers = list(scope.get("headers") or ())
            test_token: str | None = None
            req_id: str | None = None
            clean_headers: list[tuple[bytes, bytes]] = []
            cors_sfci_hdrs: list[str] = []
            cors_only_sfci = False
            origin_header: bytes | None = None
            acrm_header: bytes | None = None

            for k_raw, v_raw in raw_headers:
                k_low = k_raw.decode("latin1").lower() if isinstance(k_raw, bytes) else str(k_raw).lower()
                if k_low == SFCI_TEST_ID_HEADER:
                    test_token = v_raw.decode("latin1") if isinstance(v_raw, bytes) else str(v_raw)
                    continue
                if k_low == SFCI_REQ_ID_HEADER:
                    req_id = v_raw.decode("latin1") if isinstance(v_raw, bytes) else str(v_raw)
                    continue
                if k_low == "origin":
                    origin_header = v_raw if isinstance(v_raw, bytes) else str(v_raw).encode("latin1")
                if k_low == "access-control-request-method":
                    acrm_header = v_raw if isinstance(v_raw, bytes) else str(v_raw).encode("latin1")
                if scope_type == "http" and method == "OPTIONS" and k_low == "access-control-request-headers":
                    val_str = v_raw.decode("latin1") if isinstance(v_raw, bytes) else str(v_raw)
                    sfci_h, other_h = _parse_cors_requested_headers(val_str)
                    if sfci_h:
                        cors_sfci_hdrs = sfci_h
                        if other_h:
                            clean_headers.append((k_raw, ", ".join(other_h).encode("latin1")))
                        else:
                            cors_only_sfci = True
                        continue
                clean_headers.append((k_raw, v_raw))

            # 3. Extract and strip ?__sfci_tid / ?__sfci_rid query params
            qs_raw = scope.get("query_string", b"")
            qs_str = qs_raw.decode("latin1") if isinstance(qs_raw, bytes) else str(qs_raw)
            clean_qs, q_tid, q_rid = strip_sfci_query_string(qs_str)
            if test_token is None and q_tid is not None:
                test_token = q_tid
            if req_id is None and q_rid is not None:
                req_id = q_rid

            clean_scope = dict(scope)
            clean_scope["headers"] = clean_headers
            clean_scope["query_string"] = clean_qs.encode("latin1")
            if "raw_path" in clean_scope and isinstance(clean_scope["raw_path"], bytes):
                rp_str = clean_scope["raw_path"].decode("latin1")
                clean_rp, _, _ = strip_sfci_path_query(rp_str)
                clean_scope["raw_path"] = clean_rp.encode("latin1")

            # 4. Transparent CORS OPTIONS preflight handling (never grant origins the app refuses!)
            if scope_type == "http" and method == "OPTIONS" and cors_sfci_hdrs:
                orig_send = send

                async def cors_send(message: dict[str, Any]) -> Any:
                    if message.get("type") == "http.response.start":
                        hdrs = list(message.get("headers") or ())
                        has_allow_origin = any(
                            hk.decode("latin1").lower() == "access-control-allow-origin"
                            for hk, _ in hdrs
                        )
                        if has_allow_origin:
                            out_hdrs: list[tuple[bytes, bytes]] = []
                            found_allow = False
                            for hk, hv in hdrs:
                                if hk.decode("latin1").lower() == "access-control-allow-headers":
                                    merged = _merge_allow_headers(hv.decode("latin1"), cors_sfci_hdrs)
                                    out_hdrs.append((hk, merged.encode("latin1")))
                                    found_allow = True
                                else:
                                    out_hdrs.append((hk, hv))
                            if not found_allow:
                                out_hdrs.append(
                                    (b"access-control-allow-headers", ", ".join(cors_sfci_hdrs).encode("latin1"))
                                )
                            message = {**message, "headers": out_hdrs}
                    return await orig_send(message)

                send = cors_send

            state, ctx_tok = tracer.begin_request(test_token, req_id, host=host, port=port, url_path=path)
            completed = False
            try:
                res = await app(clean_scope, receive, send)
                completed = True
                return res
            finally:
                tracer.end_request(state, ctx_tok, completed=completed)

        sfci_asgi_app._sfci_asgi_wrapped = True  # type: ignore[attr-defined]
        return sfci_asgi_app

    def wrap_wsgi_app(self, app: Any) -> Any:
        """Wrap a WSGI application with sfci tracing, header/query stripping, CORS, and flush."""
        self._ensure_in_process_activated()
        if getattr(app, "_sfci_wsgi_wrapped", False):
            return app
        tracer = self

        def sfci_wsgi_app(environ: dict[str, Any], start_response: Any) -> Any:
            # Reuse active request context across nested wrappers (e.g. Werkzeug + Flask)
            existing_ctx = _CURRENT_REQUEST_CTX.get()
            if existing_ctx is not None and not existing_ctx.finished:
                return app(environ, start_response)

            method = str(environ.get("REQUEST_METHOD", "")).upper()
            path = str(environ.get("PATH_INFO", ""))

            # 1. Synchronous HEAD /__sfci_flush -> 204
            if method == "HEAD" and path == SFCI_FLUSH_PATH:
                tracer._is_server = True
                tracer.flush(force_boot=True)
                start_response("204 No Content", [("Content-Length", "0")])
                return [b""]

            host = environ.get("SERVER_NAME")
            port_raw = environ.get("SERVER_PORT")
            port = int(port_raw) if port_raw and str(port_raw).isdigit() else None

            # 2. Extract and strip headers & query params
            clean_env = dict(environ)
            test_token = clean_env.pop("HTTP_X_SFCI_TEST_ID", None)
            req_id = clean_env.pop("HTTP_X_SFCI_REQ_ID", None)

            qs = str(clean_env.get("QUERY_STRING", ""))
            clean_qs, q_tid, q_rid = strip_sfci_query_string(qs)
            clean_env["QUERY_STRING"] = clean_qs
            if test_token is None and q_tid is not None:
                test_token = q_tid
            if req_id is None and q_rid is not None:
                req_id = q_rid
            for uri_key in ("REQUEST_URI", "RAW_URI", "werkzeug.request.raw_uri"):
                if uri_key in clean_env and isinstance(clean_env[uri_key], str):
                    clean_env[uri_key], _, _ = strip_sfci_path_query(clean_env[uri_key])

            # 3. Transparent CORS OPTIONS preflight handling (never grant origins the app refuses!)
            cors_sfci_hdrs: list[str] = []
            if method == "OPTIONS" and "HTTP_ACCESS_CONTROL_REQUEST_HEADERS" in clean_env:
                sfci_h, other_h = _parse_cors_requested_headers(
                    str(clean_env["HTTP_ACCESS_CONTROL_REQUEST_HEADERS"])
                )
                if sfci_h:
                    cors_sfci_hdrs = sfci_h
                    if other_h:
                        clean_env["HTTP_ACCESS_CONTROL_REQUEST_HEADERS"] = ", ".join(other_h)
                    else:
                        clean_env.pop("HTTP_ACCESS_CONTROL_REQUEST_HEADERS", None)

            eff_start_response = start_response
            if cors_sfci_hdrs:
                def cors_start_response(status: str, response_headers: list[tuple[str, str]], exc_info: Any = None) -> Any:
                    has_allow_origin = any(
                        hk.lower() == "access-control-allow-origin" for hk, _ in response_headers
                    )
                    if not has_allow_origin:
                        return start_response(status, response_headers, exc_info)
                    out_hdrs: list[tuple[str, str]] = []
                    found_allow = False
                    for hk, hv in response_headers:
                        if hk.lower() == "access-control-allow-headers":
                            out_hdrs.append((hk, _merge_allow_headers(hv, cors_sfci_hdrs)))
                            found_allow = True
                        else:
                            out_hdrs.append((hk, hv))
                    if not found_allow:
                        out_hdrs.append(("Access-Control-Allow-Headers", ", ".join(cors_sfci_hdrs)))
                    return start_response(status, out_hdrs, exc_info)

                eff_start_response = cors_start_response

            state, ctx_tok = tracer.begin_request(test_token, req_id, host=host, port=port, url_path=path)
            try:
                body_iter = app(clean_env, eff_start_response)
            except BaseException:
                tracer.end_request(state, ctx_tok, completed=False)
                raise

            if isinstance(body_iter, (list, tuple)):
                tracer.end_request(state, ctx_tok, completed=True)
                return body_iter

            # Stream generator/iterator responses without buffering so SSE / endless streams
            # deliver chunks immediately and end_request runs on exhaustion or close().
            class _SfciWsgiStream:
                def __init__(self, inner: Any) -> None:
                    self._inner = inner
                    self._it = iter(inner)
                    self._closed = False

                def __iter__(self) -> _SfciWsgiStream:
                    return self

                def __next__(self) -> Any:
                    if self._closed:
                        raise StopIteration
                    tok = _CURRENT_REQUEST_CTX.set(state)
                    try:
                        return next(self._it)
                    except StopIteration:
                        self._finish(completed=True)
                        raise
                    except BaseException:
                        self._finish(completed=False)
                        raise
                    finally:
                        _CURRENT_REQUEST_CTX.reset(tok)

                def _finish(self, completed: bool) -> None:
                    if self._closed:
                        return
                    self._closed = True
                    try:
                        if hasattr(self._inner, "close"):
                            self._inner.close()
                    finally:
                        tracer.end_request(state, None, completed=completed)

                def close(self) -> None:
                    self._finish(completed=True)

            # Reset the outer context token now; __next__ re-binds state per yielded chunk
            _CURRENT_REQUEST_CTX.reset(ctx_tok)
            return _SfciWsgiStream(body_iter)

        sfci_wsgi_app._sfci_wsgi_wrapped = True  # type: ignore[attr-defined]
        return sfci_wsgi_app

    # ------------------------------------------------------------------
    # Framework Auto-Hooking (eager & lazy on import)
    # ------------------------------------------------------------------

    def _try_hook_framework(self, name: str) -> None:
        tracer = self

        # 1. anyio.to_thread.run_sync
        if (name == "anyio" or name.startswith("anyio.")) and "anyio" not in self._hooked_frameworks:
            to_thread = sys.modules.get("anyio.to_thread")
            if to_thread is not None and hasattr(to_thread, "run_sync"):
                self._hooked_frameworks.add("anyio")
                orig_run_sync = to_thread.run_sync
                self._orig_hooks["anyio.to_thread.run_sync"] = (to_thread, "run_sync", orig_run_sync)

                async def hooked_run_sync(func: Any, *args: Any, **kwargs: Any) -> Any:
                    ctx = contextvars.copy_context()
                    return await orig_run_sync(lambda *a: ctx.run(func, *a), *args, **kwargs)

                to_thread.run_sync = hooked_run_sync

        # 2. Jinja2 Environment.get_template / select_template (RAM-cached template provenance)
        if (name == "jinja2" or name.startswith("jinja2.")) and "jinja2" not in self._hooked_frameworks:
            jinja2_mod = sys.modules.get("jinja2")
            env_cls = getattr(jinja2_mod, "Environment", None) if jinja2_mod is not None else None
            if env_cls is not None and hasattr(env_cls, "get_template"):
                self._hooked_frameworks.add("jinja2")
                orig_get_tpl = env_cls.get_template
                self._orig_hooks["jinja2.Environment.get_template"] = (env_cls, "get_template", orig_get_tpl)

                def hooked_get_template(env_self: Any, tpl_name: Any, *args: Any, **kwargs: Any) -> Any:
                    tpl = orig_get_tpl(env_self, tpl_name, *args, **kwargs)
                    fname = getattr(tpl, "filename", None)
                    if isinstance(fname, str) and fname:
                        tracer.record_static_asset(fname)
                    return tpl

                env_cls.get_template = hooked_get_template

        # 3. Werkzeug serving & static asset provenance
        if (name == "werkzeug" or name.startswith("werkzeug.")) and "werkzeug.serving" not in self._hooked_frameworks:
            ws_mod = sys.modules.get("werkzeug.serving")
            if ws_mod is not None and hasattr(ws_mod, "make_server"):
                self._hooked_frameworks.add("werkzeug.serving")
                orig_make_server = ws_mod.make_server
                self._orig_hooks["werkzeug.serving.make_server"] = (ws_mod, "make_server", orig_make_server)

                def hooked_make_server(host: Any, port: Any, app: Any, *args: Any, **kwargs: Any) -> Any:
                    tracer._ensure_in_process_activated()
                    wrapped_app = tracer.wrap_wsgi_app(app) if callable(app) else app
                    return orig_make_server(host, port, wrapped_app, *args, **kwargs)

                ws_mod.make_server = hooked_make_server

                base_cls = getattr(ws_mod, "BaseWSGIServer", None)
                if base_cls is not None:
                    if not hasattr(base_cls, "get_app"):
                        def _sfci_default_get_app(s_self: Any) -> Any:
                            return getattr(s_self, "app", None)

                        base_cls.get_app = _sfci_default_get_app  # type: ignore[attr-defined]
                        self._added_attrs.append((base_cls, "get_app"))

                    orig_get_app = base_cls.get_app
                    self._orig_hooks["werkzeug.serving.BaseWSGIServer.get_app"] = (
                        base_cls,
                        "get_app",
                        orig_get_app,
                    )

                    def hooked_get_app(s_self: Any) -> Any:
                        raw_app = orig_get_app(s_self)
                        return tracer.wrap_wsgi_app(raw_app) if callable(raw_app) else raw_app

                    base_cls.get_app = hooked_get_app  # type: ignore[method-assign]

                    if hasattr(base_cls, "set_app"):
                        orig_set_app = base_cls.set_app
                        self._orig_hooks["werkzeug.serving.BaseWSGIServer.set_app"] = (
                            base_cls,
                            "set_app",
                            orig_set_app,
                        )

                        def hooked_set_app(s_self: Any, app: Any) -> Any:
                            wrapped_app = tracer.wrap_wsgi_app(app) if callable(app) else app
                            return orig_set_app(s_self, wrapped_app)

                        base_cls.set_app = hooked_set_app  # type: ignore[method-assign]

                handler_cls = getattr(ws_mod, "WSGIRequestHandler", None)
                if handler_cls is not None and hasattr(handler_cls, "run_wsgi"):
                    orig_run_wsgi = handler_cls.run_wsgi
                    self._orig_hooks["werkzeug.serving.WSGIRequestHandler.run_wsgi"] = (
                        handler_cls,
                        "run_wsgi",
                        orig_run_wsgi,
                    )

                    def hooked_run_wsgi(h_self: Any) -> Any:
                        srv = getattr(h_self, "server", None)
                        if srv is not None:
                            raw_app = getattr(srv, "app", None)
                            if callable(raw_app):
                                wrapped_app = tracer.wrap_wsgi_app(raw_app)
                                if wrapped_app is not raw_app:
                                    try:
                                        srv.app = wrapped_app
                                    except Exception:
                                        pass
                        return orig_run_wsgi(h_self)

                    handler_cls.run_wsgi = hooked_run_wsgi  # type: ignore[method-assign]

        if (name == "werkzeug" or name.startswith("werkzeug.")) and "werkzeug.utils" not in self._hooked_frameworks:
            wu_mod = sys.modules.get("werkzeug.utils")
            if wu_mod is not None and hasattr(wu_mod, "send_from_directory"):
                self._hooked_frameworks.add("werkzeug.utils")
                orig_sfd = wu_mod.send_from_directory
                self._orig_hooks["werkzeug.utils.send_from_directory"] = (wu_mod, "send_from_directory", orig_sfd)

                def hooked_sfd(directory: Any, path: Any, *args: Any, **kwargs: Any) -> Any:
                    try:
                        tracer.record_static_asset(Path(str(directory)) / str(path))
                    except Exception:
                        pass
                    return orig_sfd(directory, path, *args, **kwargs)

                wu_mod.send_from_directory = hooked_sfd

        # 4. Flask wsgi_app & send_from_directory / send_static_file
        if (name == "flask" or name.startswith("flask.")) and "flask" not in self._hooked_frameworks:
            flask_mod = sys.modules.get("flask")
            flask_cls = getattr(flask_mod, "Flask", None) if flask_mod is not None else None
            if flask_cls is not None and hasattr(flask_cls, "wsgi_app"):
                self._hooked_frameworks.add("flask")
                orig_wsgi_app = flask_cls.wsgi_app
                self._orig_hooks["flask.Flask.wsgi_app"] = (flask_cls, "wsgi_app", orig_wsgi_app)

                def hooked_flask_wsgi_app(flask_self: Any, environ: dict[str, Any], start_response: Any) -> Any:
                    wrapped = tracer.wrap_wsgi_app(lambda env, sr: orig_wsgi_app(flask_self, env, sr))
                    return wrapped(environ, start_response)

                flask_cls.wsgi_app = hooked_flask_wsgi_app

                if hasattr(flask_cls, "send_static_file"):
                    orig_ssf = flask_cls.send_static_file
                    self._orig_hooks["flask.Flask.send_static_file"] = (flask_cls, "send_static_file", orig_ssf)

                    def hooked_ssf(flask_self: Any, filename: str) -> Any:
                        static_folder = getattr(flask_self, "static_folder", None)
                        if static_folder:
                            tracer.record_static_asset(Path(str(static_folder)) / filename)
                        return orig_ssf(flask_self, filename)

                    flask_cls.send_static_file = hooked_ssf

            if flask_mod is not None and hasattr(flask_mod, "send_from_directory"):
                orig_fsfd = flask_mod.send_from_directory
                self._orig_hooks["flask.send_from_directory"] = (flask_mod, "send_from_directory", orig_fsfd)

                def hooked_flask_sfd(directory: Any, path: Any, *args: Any, **kwargs: Any) -> Any:
                    try:
                        tracer.record_static_asset(Path(str(directory)) / str(path))
                    except Exception:
                        pass
                    return orig_fsfd(directory, path, *args, **kwargs)

                flask_mod.send_from_directory = hooked_flask_sfd

        # 5. Django WSGIHandler
        if (name == "django" or name.startswith("django.")) and "django" not in self._hooked_frameworks:
            dj_wsgi = sys.modules.get("django.core.handlers.wsgi")
            handler_cls = getattr(dj_wsgi, "WSGIHandler", None) if dj_wsgi is not None else None
            if handler_cls is not None and hasattr(handler_cls, "__call__"):
                self._hooked_frameworks.add("django")
                orig_call = handler_cls.__call__
                self._orig_hooks["django.WSGIHandler.__call__"] = (handler_cls, "__call__", orig_call)

                def hooked_dj_call(h_self: Any, environ: dict[str, Any], start_response: Any) -> Any:
                    wrapped = tracer.wrap_wsgi_app(lambda env, sr: orig_call(h_self, env, sr))
                    return wrapped(environ, start_response)

                handler_cls.__call__ = hooked_dj_call

        # 6. Gunicorn BaseApplication.wsgi
        if (name == "gunicorn" or name.startswith("gunicorn.")) and "gunicorn" not in self._hooked_frameworks:
            g_base = sys.modules.get("gunicorn.app.base")
            base_cls = getattr(g_base, "BaseApplication", None) if g_base is not None else None
            if base_cls is not None and hasattr(base_cls, "wsgi"):
                self._hooked_frameworks.add("gunicorn")
                orig_wsgi = base_cls.wsgi
                self._orig_hooks["gunicorn.BaseApplication.wsgi"] = (base_cls, "wsgi", orig_wsgi)

                def hooked_g_wsgi(g_self: Any) -> Any:
                    return tracer.wrap_wsgi_app(orig_wsgi(g_self))

                base_cls.wsgi = hooked_g_wsgi

        # 7. Uvicorn ASGI
        if (name == "uvicorn" or name.startswith("uvicorn.")) and "uvicorn" not in self._hooked_frameworks:
            uv_cfg = sys.modules.get("uvicorn.config")
            cfg_cls = getattr(uv_cfg, "Config", None) if uv_cfg is not None else None
            if cfg_cls is not None and hasattr(cfg_cls, "load"):
                self._hooked_frameworks.add("uvicorn")
                orig_load = cfg_cls.load
                self._orig_hooks["uvicorn.Config.load"] = (cfg_cls, "load", orig_load)

                def hooked_uv_load(c_self: Any) -> Any:
                    res = orig_load(c_self)
                    loaded = getattr(c_self, "loaded_app", None)
                    if callable(loaded):
                        c_self.loaded_app = tracer.wrap_asgi_app(loaded)
                    return res

                cfg_cls.load = hooked_uv_load

        # 8. Starlette ASGI
        if (name == "starlette" or name.startswith("starlette.")) and "starlette" not in self._hooked_frameworks:
            st_app = sys.modules.get("starlette.applications")
            st_cls = getattr(st_app, "Starlette", None) if st_app is not None else None
            if st_cls is not None and hasattr(st_cls, "__call__"):
                self._hooked_frameworks.add("starlette")
                orig_st_call = st_cls.__call__
                self._orig_hooks["starlette.Starlette.__call__"] = (st_cls, "__call__", orig_st_call)

                async def hooked_st_call(s_self: Any, scope: dict[str, Any], receive: Any, send: Any) -> Any:
                    wrapped = tracer.wrap_asgi_app(lambda sc, rc, sn: orig_st_call(s_self, sc, rc, sn))
                    return await wrapped(scope, receive, send)

                st_cls.__call__ = hooked_st_call

        # 9. Hypercorn ASGI/WSGI (programmatic serve + CLI load_application & worker_serve)
        def _wrap_hypercorn_app(app: Any) -> Any:
            cls_name = type(app).__name__
            inner = getattr(app, "app", None)
            if cls_name == "ASGIWrapper" and callable(inner):
                wrapped_inner = tracer.wrap_asgi_app(inner)
                if wrapped_inner is not inner:
                    app.app = wrapped_inner
                return app
            if cls_name == "WSGIWrapper" and callable(inner):
                wrapped_inner = tracer.wrap_wsgi_app(inner)
                if wrapped_inner is not inner:
                    app.app = wrapped_inner
                return app
            return tracer.wrap_asgi_app(app) if callable(app) else app

        if name == "hypercorn" or name.startswith("hypercorn."):
            hc_mod = sys.modules.get("hypercorn.asyncio")
            if hc_mod is not None and hasattr(hc_mod, "serve") and "hypercorn.asyncio.serve" not in self._orig_hooks:
                orig_serve = hc_mod.serve
                self._orig_hooks["hypercorn.asyncio.serve"] = (hc_mod, "serve", orig_serve)

                async def hooked_hc_serve(app: Any, config: Any, *args: Any, **kwargs: Any) -> Any:
                    return await orig_serve(_wrap_hypercorn_app(app), config, *args, **kwargs)

                hc_mod.serve = hooked_hc_serve

            hc_run = sys.modules.get("hypercorn.asyncio.run")
            if hc_run is not None and hasattr(hc_run, "worker_serve") and "hypercorn.asyncio.run.worker_serve" not in self._orig_hooks:
                orig_wserve = hc_run.worker_serve
                self._orig_hooks["hypercorn.asyncio.run.worker_serve"] = (hc_run, "worker_serve", orig_wserve)

                async def hooked_hc_wserve(app: Any, config: Any, *args: Any, **kwargs: Any) -> Any:
                    return await orig_wserve(_wrap_hypercorn_app(app), config, *args, **kwargs)

                hc_run.worker_serve = hooked_hc_wserve

            hc_utils = sys.modules.get("hypercorn.utils")
            if hc_utils is not None and hasattr(hc_utils, "load_application") and "hypercorn.utils.load_application" not in self._orig_hooks:
                orig_load_app = hc_utils.load_application
                self._orig_hooks["hypercorn.utils.load_application"] = (hc_utils, "load_application", orig_load_app)

                def hooked_hc_load_app(*args: Any, **kwargs: Any) -> Any:
                    app = orig_load_app(*args, **kwargs)
                    return _wrap_hypercorn_app(app)

                hc_utils.load_application = hooked_hc_load_app

        # 10. aiohttp.web
        if (name == "aiohttp" or name.startswith("aiohttp.")) and "aiohttp" not in self._hooked_frameworks:
            aio_web = sys.modules.get("aiohttp.web")
            app_cls = getattr(aio_web, "Application", None) if aio_web is not None else None
            if app_cls is not None and hasattr(app_cls, "_handle"):
                self._hooked_frameworks.add("aiohttp")
                orig_handle = app_cls._handle
                self._orig_hooks["aiohttp.web.Application._handle"] = (app_cls, "_handle", orig_handle)

                async def hooked_aio_handle(a_self: Any, request: Any) -> Any:
                    existing_ctx = _CURRENT_REQUEST_CTX.get()
                    if existing_ctx is not None and not existing_ctx.finished:
                        return await orig_handle(a_self, request)
                    method = str(getattr(request, "method", "")).upper()
                    path = str(getattr(request, "path", ""))
                    if method == "HEAD" and path == SFCI_FLUSH_PATH:
                        tracer._is_server = True
                        tracer.flush(force_boot=True)
                        return aio_web.Response(status=204)

                    headers = request.headers
                    test_token = headers.get("X-SFCI-Test-Id") or headers.get("x-sfci-test-id")
                    req_id = headers.get("X-SFCI-Req-Id") or headers.get("x-sfci-req-id")
                    qs = str(getattr(request, "query_string", ""))
                    clean_qs, q_tid, q_rid = strip_sfci_query_string(qs)
                    if test_token is None and q_tid is not None:
                        test_token = q_tid
                    if req_id is None and q_rid is not None:
                        req_id = q_rid

                    # Transparent CORS OPTIONS preflight (never grant origins the app refuses!)
                    acrh = headers.get("Access-Control-Request-Headers") or headers.get("access-control-request-headers")
                    cors_sfci_hdrs: list[str] = []
                    if method == "OPTIONS" and acrh:
                        sfci_h, _ = _parse_cors_requested_headers(acrh)
                        if sfci_h:
                            cors_sfci_hdrs = sfci_h

                    # Strip SFCI headers & query params before app sees request
                    clean_hdrs = [
                        (k, v)
                        for k, v in headers.items()
                        if k.lower() not in _SFCI_HEADERS_LOWER
                    ]
                    if cors_sfci_hdrs:
                        _, other_h = _parse_cors_requested_headers(acrh or "")
                        if other_h:
                            clean_hdrs = [
                                (k, ", ".join(other_h) if k.lower() == "access-control-request-headers" else v)
                                for k, v in clean_hdrs
                            ]
                        else:
                            clean_hdrs = [
                                (k, v) for k, v in clean_hdrs if k.lower() != "access-control-request-headers"
                            ]
                    try:
                        from multidict import CIMultiDictProxy, CIMultiDict  # type: ignore[import-not-found]
                        clean_rel_url = request.rel_url.with_query(
                            urllib.parse.parse_qsl(clean_qs, keep_blank_values=True)
                        )
                        request = request.clone(
                            headers=CIMultiDictProxy(CIMultiDict(clean_hdrs)),
                            rel_url=clean_rel_url,
                        )
                    except Exception:
                        pass

                    host_hdr = getattr(request, "host", "")
                    host_p = host_hdr.split(":")[0] if host_hdr else None
                    port_p = int(host_hdr.split(":")[1]) if ":" in host_hdr and host_hdr.split(":")[1].isdigit() else None

                    state, ctx_tok = tracer.begin_request(test_token, req_id, host=host_p, port=port_p, url_path=path)
                    completed = False
                    try:
                        resp = await orig_handle(a_self, request)
                        if cors_sfci_hdrs and hasattr(resp, "headers") and "Access-Control-Allow-Origin" in resp.headers:
                            existing = resp.headers.get("Access-Control-Allow-Headers")
                            resp.headers["Access-Control-Allow-Headers"] = _merge_allow_headers(existing, cors_sfci_hdrs)
                        completed = True
                        return resp
                    finally:
                        tracer.end_request(state, None, completed=completed)

                app_cls._handle = hooked_aio_handle

        # 12. httpx.Client / AsyncClient outbound loopback propagation & client request recording
        if name == "httpx" or name.startswith("httpx."):
            httpx_mod = sys.modules.get("httpx")
            if httpx_mod is not None:
                client_cls = getattr(httpx_mod, "Client", None)
                aclient_cls = getattr(httpx_mod, "AsyncClient", None)

                if client_cls is not None and hasattr(client_cls, "send") and "httpx.Client.send" not in self._orig_hooks:
                    orig_send_sync = client_cls.send
                    self._orig_hooks["httpx.Client.send"] = (client_cls, "send", orig_send_sync)

                    def hooked_httpx_send(c_self: Any, request: Any, *args: Any, **kwargs: Any) -> Any:
                        ctx = _CURRENT_REQUEST_CTX.get()
                        url = getattr(request, "url", None)
                        host = str(getattr(url, "host", "") or "")
                        port_val = getattr(url, "port", None)
                        scheme = str(getattr(url, "scheme", "http") or "http")
                        port = int(port_val) if port_val else (443 if scheme == "https" else 80)
                        started = _now_ms()
                        injected_req_id: str | None = None
                        if ctx is not None and not ctx.finished and host:
                            if tracer._is_loopback_host(host):
                                if ctx.test_token:
                                    injected_req_id = tracer._next_client_req_id()
                                    if "x-sfci-test-id" not in request.headers:
                                        request.headers["X-SFCI-Test-Id"] = ctx.test_token
                                    if "x-sfci-req-id" not in request.headers:
                                        request.headers["X-SFCI-Req-Id"] = injected_req_id
                            else:
                                ctx.mark_unskippable("external-socket")
                        finished = False
                        try:
                            resp = orig_send_sync(c_self, request, *args, **kwargs)
                            finished = True
                            return resp
                        finally:
                            if injected_req_id is not None and ctx is not None and ctx.test_token:
                                tracer._record_client_request(
                                    ctx.test_token, injected_req_id, host, port, started, _now_ms(), finished=finished
                                )

                    client_cls.send = hooked_httpx_send

                if aclient_cls is not None and hasattr(aclient_cls, "send") and "httpx.AsyncClient.send" not in self._orig_hooks:
                    orig_send_async = aclient_cls.send
                    self._orig_hooks["httpx.AsyncClient.send"] = (aclient_cls, "send", orig_send_async)

                    async def hooked_httpx_asend(c_self: Any, request: Any, *args: Any, **kwargs: Any) -> Any:
                        ctx = _CURRENT_REQUEST_CTX.get()
                        url = getattr(request, "url", None)
                        host = str(getattr(url, "host", "") or "")
                        port_val = getattr(url, "port", None)
                        scheme = str(getattr(url, "scheme", "http") or "http")
                        port = int(port_val) if port_val else (443 if scheme == "https" else 80)
                        started = _now_ms()
                        injected_req_id: str | None = None
                        if ctx is not None and not ctx.finished and host:
                            if tracer._is_loopback_host(host):
                                if ctx.test_token:
                                    injected_req_id = tracer._next_client_req_id()
                                    if "x-sfci-test-id" not in request.headers:
                                        request.headers["X-SFCI-Test-Id"] = ctx.test_token
                                    if "x-sfci-req-id" not in request.headers:
                                        request.headers["X-SFCI-Req-Id"] = injected_req_id
                            else:
                                ctx.mark_unskippable("external-socket")
                        finished = False
                        try:
                            resp = await orig_send_async(c_self, request, *args, **kwargs)
                            finished = True
                            return resp
                        finally:
                            if injected_req_id is not None and ctx is not None and ctx.test_token:
                                tracer._record_client_request(
                                    ctx.test_token, injected_req_id, host, port, started, _now_ms(), finished=finished
                                )

                    aclient_cls.send = hooked_httpx_asend

        # 11. wsgiref.simple_server.WSGIServer.set_app
        if (name == "wsgiref" or name.startswith("wsgiref.")) and "wsgiref" not in self._hooked_frameworks:
            wr_mod = sys.modules.get("wsgiref.simple_server")
            srv_cls = getattr(wr_mod, "WSGIServer", None) if wr_mod is not None else None
            if srv_cls is not None and hasattr(srv_cls, "set_app"):
                self._hooked_frameworks.add("wsgiref")
                orig_set_app = srv_cls.set_app
                self._orig_hooks["wsgiref.WSGIServer.set_app"] = (srv_cls, "set_app", orig_set_app)

                def hooked_set_app(s_self: Any, application: Any) -> Any:
                    return orig_set_app(s_self, tracer.wrap_wsgi_app(application))

                srv_cls.set_app = hooked_set_app

    # ------------------------------------------------------------------
    # Install / Uninstall
    # ------------------------------------------------------------------

    def install(self) -> None:
        global _ACTIVE_SERVER_TRACER, _SERVER_AUDIT_INSTALLED
        if self._installed:
            return
        if not _SERVER_AUDIT_INSTALLED:
            sys.addaudithook(_server_audit_hook)
            _SERVER_AUDIT_INSTALLED = True
        _ACTIVE_SERVER_TRACER = self

        tracer = self

        # 1. Context propagation: ThreadPoolExecutor.submit & asyncio loop.run_in_executor
        orig_tpe_submit = concurrent.futures.ThreadPoolExecutor.submit
        self._orig_hooks["ThreadPoolExecutor.submit"] = (
            concurrent.futures.ThreadPoolExecutor,
            "submit",
            orig_tpe_submit,
        )

        def hooked_tpe_submit(pool_self: Any, fn: Any, /, *args: Any, **kwargs: Any) -> Any:
            ctx = contextvars.copy_context()
            return orig_tpe_submit(pool_self, lambda: ctx.run(fn, *args, **kwargs))

        concurrent.futures.ThreadPoolExecutor.submit = hooked_tpe_submit  # type: ignore[method-assign]

        orig_run_in_exec = asyncio.BaseEventLoop.run_in_executor
        self._orig_hooks["BaseEventLoop.run_in_executor"] = (
            asyncio.BaseEventLoop,
            "run_in_executor",
            orig_run_in_exec,
        )

        def hooked_run_in_exec(loop_self: Any, executor: Any, func: Any, *args: Any) -> Any:
            ctx = contextvars.copy_context()
            return orig_run_in_exec(loop_self, executor, lambda: ctx.run(func, *args))

        asyncio.BaseEventLoop.run_in_executor = hooked_run_in_exec  # type: ignore[method-assign]

        # 2. stdlib http.server.BaseHTTPRequestHandler
        orig_handle_one = http.server.BaseHTTPRequestHandler.handle_one_request
        self._orig_hooks["BaseHTTPRequestHandler.handle_one_request"] = (
            http.server.BaseHTTPRequestHandler,
            "handle_one_request",
            orig_handle_one,
        )

        def hooked_handle_one(handler_self: http.server.BaseHTTPRequestHandler) -> None:
            orig_parse = handler_self.parse_request
            state_box: list[tuple[RequestSpanState, contextvars.Token[RequestSpanState | None]] | None] = [None]
            handled_short_circuit = [False]
            cors_sfci_box: list[list[str]] = [[]]

            def wrapped_parse() -> bool:
                ok = orig_parse()
                if not ok:
                    return False
                cmd = str(getattr(handler_self, "command", "")).upper()
                raw_path = str(getattr(handler_self, "path", ""))
                path_only = raw_path.split("?", 1)[0]

                # HEAD /__sfci_flush -> 204
                if cmd == "HEAD" and path_only == SFCI_FLUSH_PATH:
                    tracer._is_server = True
                    tracer.flush(force_boot=True)
                    handler_self.send_response(204)
                    handler_self.send_header("Content-Length", "0")
                    handler_self.end_headers()
                    handled_short_circuit[0] = True
                    return False

                # Extract & strip headers
                test_token = handler_self.headers.get("X-SFCI-Test-Id")
                req_id = handler_self.headers.get("X-SFCI-Req-Id")
                if "X-SFCI-Test-Id" in handler_self.headers:
                    del handler_self.headers["X-SFCI-Test-Id"]
                if "X-SFCI-Req-Id" in handler_self.headers:
                    del handler_self.headers["X-SFCI-Req-Id"]

                # Strip query params
                clean_path, q_tid, q_rid = strip_sfci_path_query(raw_path)
                handler_self.path = clean_path
                if test_token is None and q_tid is not None:
                    test_token = q_tid
                if req_id is None and q_rid is not None:
                    req_id = q_rid

                # CORS OPTIONS preflight (strip sfci headers; never grant origins the app refuses!)
                if cmd == "OPTIONS":
                    acrh = handler_self.headers.get("Access-Control-Request-Headers")
                    if acrh:
                        sfci_h, other_h = _parse_cors_requested_headers(acrh)
                        if sfci_h:
                            cors_sfci_box[0] = sfci_h
                            del handler_self.headers["Access-Control-Request-Headers"]
                            if other_h:
                                handler_self.headers["Access-Control-Request-Headers"] = ", ".join(other_h)

                srv_addr = getattr(handler_self.server, "server_address", None)
                host = str(srv_addr[0]) if isinstance(srv_addr, tuple) and len(srv_addr) >= 1 else None
                port = int(srv_addr[1]) if isinstance(srv_addr, tuple) and len(srv_addr) >= 2 else None
                state_box[0] = tracer.begin_request(test_token, req_id, host=host, port=port, url_path=path_only)
                return True

            orig_send_header = handler_self.send_header
            orig_end_headers = handler_self.end_headers
            saw_allow_origin = [False]

            def wrapped_send_header(keyword: str, value: str) -> None:
                if keyword.lower() == "access-control-allow-origin":
                    saw_allow_origin[0] = True
                orig_send_header(keyword, value)

            def wrapped_end_headers() -> None:
                if cors_sfci_box[0] and saw_allow_origin[0] and not handled_short_circuit[0]:
                    orig_send_header("Access-Control-Allow-Headers", ", ".join(cors_sfci_box[0]))
                orig_end_headers()

            handler_self.parse_request = wrapped_parse  # type: ignore[method-assign]
            handler_self.send_header = wrapped_send_header  # type: ignore[method-assign]
            handler_self.end_headers = wrapped_end_headers  # type: ignore[method-assign]
            completed = False
            try:
                orig_handle_one(handler_self)
                completed = True
            finally:
                handler_self.parse_request = orig_parse  # type: ignore[method-assign]
                handler_self.send_header = orig_send_header  # type: ignore[method-assign]
                handler_self.end_headers = orig_end_headers  # type: ignore[method-assign]
                if state_box[0] is not None:
                    st, tok = state_box[0]
                    tracer.end_request(st, tok, completed=completed)

        http.server.BaseHTTPRequestHandler.handle_one_request = hooked_handle_one  # type: ignore[method-assign]

        # 3. socket.bind & socket.listen to track server endpoints and detect real servers
        orig_sock_bind = socket.socket.bind
        orig_sock_listen = socket.socket.listen
        self._orig_hooks["socket.bind"] = (socket.socket, "bind", orig_sock_bind)
        self._orig_hooks["socket.listen"] = (socket.socket, "listen", orig_sock_listen)

        def hooked_sock_bind(sock_self: socket.socket, address: Any) -> Any:
            res = orig_sock_bind(sock_self, address)
            try:
                sn = sock_self.getsockname()
                fam = sock_self.family
                if fam in (socket.AF_INET, socket.AF_INET6) and isinstance(sn, tuple) and len(sn) >= 2:
                    self._bound_sock_addrs.add((fam, str(sn[0]), int(sn[1])))
                    if int(sn[1]) > 0:
                        self.register_endpoint(str(sn[0]), int(sn[1]))
            except OSError:
                pass
            return res

        def hooked_sock_listen(sock_self: socket.socket, *args: Any, **kwargs: Any) -> Any:
            res = orig_sock_listen(sock_self, *args, **kwargs)
            # In in-process pytest mode, a listening socket alone (for example a
            # fixture that binds before making any request) must not emit a phantom
            # server_boot span. begin_request() marks the process as a server.
            if not self.in_process:
                self._is_server = True
            try:
                sn = sock_self.getsockname()
                fam = sock_self.family
                if fam in (socket.AF_INET, socket.AF_INET6) and isinstance(sn, tuple) and len(sn) >= 2:
                    self._bound_sock_addrs.add((fam, str(sn[0]), int(sn[1])))
                    if int(sn[1]) > 0:
                        self.register_endpoint(str(sn[0]), int(sn[1]))
            except OSError:
                pass
            return res

        socket.socket.bind = hooked_sock_bind  # type: ignore[method-assign]
        socket.socket.listen = hooked_sock_listen  # type: ignore[method-assign]

        # 3b. Outbound http.client.HTTPConnection.request propagation (covers http.client/urllib/requests)
        orig_http_request = http.client.HTTPConnection.request
        self._orig_hooks["http.client.HTTPConnection.request"] = (
            http.client.HTTPConnection,
            "request",
            orig_http_request,
        )

        def hooked_http_request(
            conn_self: http.client.HTTPConnection,
            method: str,
            url: str,
            body: Any = None,
            headers: Any = None,
            *args: Any,
            **kwargs: Any,
        ) -> Any:
            ctx = _CURRENT_REQUEST_CTX.get()
            host = str(getattr(conn_self, "host", "") or "")
            port = int(getattr(conn_self, "port", 80) or 80)
            hdr_dict = dict(headers) if headers is not None else {}
            injected_req_id: str | None = None
            started = _now_ms()
            if ctx is not None and not ctx.finished and host:
                if tracer._is_loopback_host(host):
                    if ctx.test_token:
                        low_keys = {k.lower() for k in hdr_dict}
                        if SFCI_TEST_ID_HEADER not in low_keys:
                            hdr_dict["X-SFCI-Test-Id"] = ctx.test_token
                        if SFCI_REQ_ID_HEADER not in low_keys:
                            injected_req_id = tracer._next_client_req_id()
                            hdr_dict["X-SFCI-Req-Id"] = injected_req_id
                else:
                    ctx.mark_unskippable("external-socket")
            finished = False
            try:
                res = orig_http_request(conn_self, method, url, body, hdr_dict, *args, **kwargs)
                finished = True
                return res
            finally:
                if injected_req_id is not None and ctx is not None and ctx.test_token:
                    tracer._record_client_request(
                        ctx.test_token, injected_req_id, host, port, started, _now_ms(), finished=finished
                    )

        http.client.HTTPConnection.request = hooked_http_request  # type: ignore[method-assign]

        # 6. Lazy import hook for frameworks & PG drivers
        orig_import = builtins.__import__
        orig_import_module = importlib.import_module
        self._orig_hooks["builtins.__import__"] = (builtins, "__import__", orig_import)
        self._orig_hooks["importlib.import_module"] = (importlib, "import_module", orig_import_module)

        _WATCHED_ROOTS = frozenset(
            {
                "anyio", "jinja2", "werkzeug", "flask", "django", "gunicorn",
                "uvicorn", "starlette", "hypercorn", "aiohttp", "wsgiref", "httpx",
                "psycopg", "psycopg2", "psycopg_pool", "asyncpg",
            }
        )

        def _after_import(mod_name: str, mod: Any) -> None:
            if not isinstance(mod_name, str) or not mod_name:
                return
            root = mod_name.split(".", 1)[0]
            if root in _WATCHED_ROOTS:
                tracer._try_hook_framework(mod_name)
                try_hook_pg_module(mod_name, mod)

        def hooked_import(name: str, globals: Any = None, locals: Any = None, fromlist: Any = (), level: int = 0) -> Any:
            mod = orig_import(name, globals, locals, fromlist, level)
            if level == 0:
                _after_import(name, mod)
            return mod

        def hooked_import_module(name: str, package: str | None = None) -> Any:
            mod = orig_import_module(name, package)
            _after_import(name, mod)
            return mod

        builtins.__import__ = hooked_import
        importlib.import_module = hooked_import_module

        # Hook any already-imported frameworks & DB drivers
        for mod_name in list(sys.modules):
            root = mod_name.split(".", 1)[0]
            if root in _WATCHED_ROOTS:
                self._try_hook_framework(mod_name)
        install_sqlite_hooks(self._on_db_event)
        install_pg_hooks(self._on_db_event, self._on_socket_event)

        # 7. Env hooks (eager so pre-wrap server-thread env reads are never missed)
        # and cache hooks + repo-only sys.monitoring (deferred in in-process pytest mode
        # until the first server wrap or non-main-thread repo activity so subprocess-server
        # suites incur zero per-call monitoring or lru_cache wrapper overhead).
        self._install_env_hooks()
        if self.in_process:
            self._in_process_deferred = True
        else:
            self._install_cache_hooks()
            self._install_monitoring()

        self._active = True
        self._installed = True
        atexit.register(self.flush)
        self._install_sigterm_flush()

    def _install_env_hooks(self) -> None:
        if self._env_hooks_installed:
            return
        tracer = self
        # 4. os.environ hooks (strict secret-env provenance + full-env detection)
        env_cls = os.environ.__class__
        orig_getenv = os.getenv
        orig_getenvb = getattr(os, "getenvb", None)
        orig_getitem = env_cls.__getitem__
        orig_setitem = env_cls.__setitem__
        orig_delitem = env_cls.__delitem__
        orig_get = env_cls.get
        orig_contains = env_cls.__contains__
        orig_iter = env_cls.__iter__
        orig_copy = env_cls.copy
        orig_keys = env_cls.keys
        orig_items = env_cls.items
        orig_values = env_cls.values

        self._orig_hooks["os.getenv"] = (os, "getenv", orig_getenv)
        if orig_getenvb is not None:
            self._orig_hooks["os.getenvb"] = (os, "getenvb", orig_getenvb)
        self._orig_hooks["env.__getitem__"] = (env_cls, "__getitem__", orig_getitem)
        self._orig_hooks["env.__setitem__"] = (env_cls, "__setitem__", orig_setitem)
        self._orig_hooks["env.__delitem__"] = (env_cls, "__delitem__", orig_delitem)
        self._orig_hooks["env.get"] = (env_cls, "get", orig_get)
        self._orig_hooks["env.__contains__"] = (env_cls, "__contains__", orig_contains)
        self._orig_hooks["env.__iter__"] = (env_cls, "__iter__", orig_iter)
        self._orig_hooks["env.copy"] = (env_cls, "copy", orig_copy)
        for view_attr, orig_view in (("keys", orig_keys), ("items", orig_items), ("values", orig_values)):
            if view_attr in env_cls.__dict__:
                self._orig_hooks[f"env.{view_attr}"] = (env_cls, view_attr, orig_view)
            else:
                self._orig_inherited_hooks.append((env_cls, view_attr))

        def hooked_getenv(key: str, default: Any = None) -> Any:
            val = orig_getenv(key, None)
            tracer._record_env_read(key, val)
            return default if val is None else val

        def hooked_getenvb(key: bytes, default: Any = None) -> Any:
            val = orig_getenvb(key, None)
            val_s = val.decode("utf-8", "surrogateescape") if isinstance(val, bytes) else None
            tracer._record_env_read(key, val_s)
            return default if val is None else val

        def hooked_env_getitem(env_self: Any, key: Any) -> Any:
            try:
                val = orig_getitem(env_self, key)
            except KeyError:
                tracer._record_env_read(key, None)
                raise
            val_s = val.decode("utf-8", "surrogateescape") if isinstance(val, bytes) else str(val)
            tracer._record_env_read(key, val_s)
            return val

        def hooked_env_get(env_self: Any, key: Any, default: Any = None) -> Any:
            sentinel = object()
            val = orig_get(env_self, key, sentinel)
            if val is sentinel:
                tracer._record_env_read(key, None)
                return default
            val_s = val.decode("utf-8", "surrogateescape") if isinstance(val, bytes) else str(val)
            tracer._record_env_read(key, val_s)
            return val

        def hooked_env_contains(env_self: Any, key: Any) -> bool:
            present = orig_contains(env_self, key)
            val = orig_get(env_self, key, None) if present else None
            val_s = val.decode("utf-8", "surrogateescape") if isinstance(val, bytes) else (str(val) if val is not None else None)
            tracer._record_env_read(key, val_s)
            return present

        def hooked_env_setitem(env_self: Any, key: Any, value: Any) -> None:
            key_s = key.decode("utf-8", "surrogateescape") if isinstance(key, bytes) else str(key)
            val_s = value.decode("utf-8", "surrogateescape") if isinstance(value, bytes) else str(value)
            tracer.secret_provenance.record_write(key_s, val_s, tracer._env_write_caller_is_repo_code())
            orig_setitem(env_self, key, value)

        def hooked_env_delitem(env_self: Any, key: Any) -> None:
            key_s = key.decode("utf-8", "surrogateescape") if isinstance(key, bytes) else str(key)
            tracer.secret_provenance.record_delete(key_s)
            orig_delitem(env_self, key)

        def hooked_env_iter(env_self: Any) -> Any:
            tracer._record_full_env_read()
            return orig_iter(env_self)

        def hooked_env_copy(env_self: Any) -> Any:
            tracer._record_full_env_read()
            return orig_copy(env_self)

        def hooked_env_keys(env_self: Any) -> Any:
            tracer._record_full_env_read()
            return orig_keys(env_self)

        def hooked_env_items(env_self: Any) -> Any:
            tracer._record_full_env_read()
            return orig_items(env_self)

        def hooked_env_values(env_self: Any) -> Any:
            tracer._record_full_env_read()
            return orig_values(env_self)

        os.getenv = hooked_getenv
        if orig_getenvb is not None:
            os.getenvb = hooked_getenvb
        env_cls.__getitem__ = hooked_env_getitem
        env_cls.__setitem__ = hooked_env_setitem
        env_cls.__delitem__ = hooked_env_delitem
        env_cls.get = hooked_env_get
        env_cls.__contains__ = hooked_env_contains
        env_cls.__iter__ = hooked_env_iter
        env_cls.copy = hooked_env_copy
        env_cls.keys = hooked_env_keys
        env_cls.items = hooked_env_items
        env_cls.values = hooked_env_values
        self._env_hooks_installed = True

    def _install_cache_hooks(self) -> None:
        if getattr(self, "_cache_hooks_installed", False):
            return
        tracer = self
        # 5. functools.lru_cache / cache / cached_property (WITHOUT restart_events()!)
        orig_lru_cache = functools.lru_cache
        orig_cache = getattr(functools, "cache", None)
        orig_cached_prop_get = functools.cached_property.__get__
        self._orig_hooks["functools.lru_cache"] = (functools, "lru_cache", orig_lru_cache)
        if orig_cache is not None:
            self._orig_hooks["functools.cache"] = (functools, "cache", orig_cache)
        self._orig_hooks["functools.cached_property.__get__"] = (
            functools.cached_property,
            "__get__",
            orig_cached_prop_get,
        )

        def _wrap_cached_fn(user_fn: Any, make_cached: Any) -> Any:
            call_state = threading.local()

            @functools.wraps(user_fn)
            def _inner(*args: Any, **kwargs: Any) -> Any:
                call_state.missed = True
                return user_fn(*args, **kwargs)

            cached_wrapper = make_cached(_inner)
            fn_id = id(cached_wrapper)
            code = getattr(user_fn, "__code__", None)

            @functools.wraps(user_fn)
            def tracked(*args: Any, **kwargs: Any) -> Any:
                if not tracer._active or tracer._should_ignore_activity():
                    return cached_wrapper(*args, **kwargs)
                bucket, _ = tracer._current_bucket()
                if code is not None:
                    rel = tracer._rel_code_filename(code.co_filename)
                    if rel is not None and rel.endswith(".py"):
                        bucket.add_func(rel, tracer._normalize_py_qualname(rel, code.co_qualname))
                prev_missed = getattr(call_state, "missed", False)
                call_state.missed = False
                frame = _new_dep_frame()
                with bucket.lock:
                    bucket.dep_frame_stack.append(frame)
                try:
                    result = cached_wrapper(*args, **kwargs)
                    was_miss = bool(call_state.missed)
                finally:
                    call_state.missed = prev_missed
                    with bucket.lock:
                        if bucket.dep_frame_stack and bucket.dep_frame_stack[-1] is frame:
                            bucket.dep_frame_stack.pop()
                cache_key: tuple[Any, ...] = (
                    (fn_id, args, tuple(sorted(kwargs.items()))) if kwargs else (fn_id, args)
                )
                try:
                    hash(cache_key)
                except TypeError:
                    cache_key = (fn_id, None)
                if was_miss:
                    with tracer._state_lock:
                        tracer._lru_dep_cache[cache_key] = frame
                else:
                    with tracer._state_lock:
                        recorded = tracer._lru_dep_cache.get(cache_key)
                    if recorded is not None:
                        bucket.merge_frame(recorded)
                return result

            tracked.cache_info = cached_wrapper.cache_info  # type: ignore[attr-defined]
            tracked.cache_clear = cached_wrapper.cache_clear  # type: ignore[attr-defined]
            tracked.cache_parameters = cached_wrapper.cache_parameters  # type: ignore[attr-defined]
            tracked.__wrapped__ = user_fn  # type: ignore[attr-defined]
            return tracked

        def hooked_lru_cache(maxsize: Any = 128, typed: bool = False) -> Any:
            if callable(maxsize) and isinstance(typed, bool):
                user_fn = maxsize
                return _wrap_cached_fn(user_fn, orig_lru_cache(maxsize=128, typed=typed))

            def decorator(user_fn: Any) -> Any:
                return _wrap_cached_fn(user_fn, orig_lru_cache(maxsize=maxsize, typed=typed))

            return decorator

        def hooked_cached_prop_get(cp_self: Any, instance: Any, owner: Any = None) -> Any:
            if not tracer._active or instance is None or tracer._should_ignore_activity():
                return orig_cached_prop_get(cp_self, instance, owner)
            bucket, _ = tracer._current_bucket()
            fn = getattr(cp_self, "func", None)
            code = getattr(fn, "__code__", None)
            if code is not None:
                rel = tracer._rel_code_filename(code.co_filename)
                if rel is not None and rel.endswith(".py"):
                    bucket.add_func(rel, tracer._normalize_py_qualname(rel, code.co_qualname))
            attrname = getattr(cp_self, "attrname", None)
            inst_dict = getattr(instance, "__dict__", None)
            ckey = (id(cp_self), id(instance))
            if attrname is not None and isinstance(inst_dict, dict) and attrname in inst_dict:
                with tracer._state_lock:
                    recorded = tracer._cached_prop_dep_cache.get(ckey)
                if recorded is not None:
                    bucket.merge_frame(recorded)
                return inst_dict[attrname]
            frame = _new_dep_frame()
            with bucket.lock:
                bucket.dep_frame_stack.append(frame)
            try:
                res = orig_cached_prop_get(cp_self, instance, owner)
            finally:
                with bucket.lock:
                    if bucket.dep_frame_stack and bucket.dep_frame_stack[-1] is frame:
                        bucket.dep_frame_stack.pop()
            with tracer._state_lock:
                tracer._cached_prop_dep_cache[ckey] = frame
            return res

        functools.lru_cache = hooked_lru_cache
        if orig_cache is not None:
            functools.cache = lambda user_fn: hooked_lru_cache(maxsize=None)(user_fn)
        functools.cached_property.__get__ = hooked_cached_prop_get  # type: ignore[method-assign]
        self._cache_hooks_installed = True

    def _install_monitoring(self) -> None:
        if self._tool_id is not None:
            return
        self._tool_id = _acquire_server_tool_id()
        events = sys.monitoring.events.PY_START | sys.monitoring.events.PY_RESUME
        sys.monitoring.register_callback(self._tool_id, sys.monitoring.events.PY_START, self._on_py_event)
        sys.monitoring.register_callback(self._tool_id, sys.monitoring.events.PY_RESUME, self._on_py_event)
        sys.monitoring.set_events(self._tool_id, events)

    def _ensure_in_process_activated(self) -> None:
        """Lazily enable cache hooks and sys.monitoring on first in-process server wrap or non-main-thread repo activity."""
        if not self._in_process_deferred:
            return
        with self._state_lock:
            if not self._in_process_deferred or not self._active:
                return
            self._install_cache_hooks()
            self._install_monitoring()
            self._in_process_deferred = False

    def uninstall(self) -> None:
        global _ACTIVE_SERVER_TRACER
        self._active = False
        self._in_process_deferred = False
        if not self._installed:
            return
        try:
            self.flush()
        except Exception:
            pass
        if _ACTIVE_SERVER_TRACER is self:
            _ACTIVE_SERVER_TRACER = None
        if self._tool_id is not None:
            try:
                sys.monitoring.set_events(self._tool_id, 0)
                sys.monitoring.register_callback(self._tool_id, sys.monitoring.events.PY_START, None)
                sys.monitoring.register_callback(self._tool_id, sys.monitoring.events.PY_RESUME, None)
                sys.monitoring.free_tool_id(self._tool_id)
            except Exception:
                pass
            self._tool_id = None

        for target, attr, orig in list(self._orig_hooks.values()):
            try:
                setattr(target, attr, orig)
            except Exception:
                pass
        self._orig_hooks.clear()
        self._env_hooks_installed = False
        self._cache_hooks_installed = False
        for target, attr in self._orig_inherited_hooks:
            try:
                delattr(target, attr)
            except Exception:
                pass
        self._orig_inherited_hooks.clear()
        for target, attr in self._added_attrs:
            try:
                delattr(target, attr)
            except Exception:
                pass
        self._added_attrs.clear()
        self._hooked_frameworks.clear()
        uninstall_sqlite_hooks()
        uninstall_pg_hooks()
        with self._write_lock:
            for attr in ("_ndjson_fh", "_client_req_fh"):
                fh = getattr(self, attr, None)
                setattr(self, attr, None)
                if fh is not None:
                    try:
                        fh.close()
                    except Exception:
                        pass
        self._restore_sigterm_flush()
        self._installed = False


def get_active_server_tracer() -> ServerTracer | None:
    return _ACTIVE_SERVER_TRACER


def auto_install_if_recording(in_process: bool = False) -> ServerTracer | None:
    """Install ServerTracer automatically when SFCI_TRACE_MODE=record."""
    if os.environ.get("SFCI_TRACE_MODE") != "record":
        return None
    existing = _ACTIVE_SERVER_TRACER
    if existing is not None:
        if in_process:
            existing.in_process = True
        return existing
    tracer = ServerTracer(in_process=in_process)
    tracer.install()
    return tracer
