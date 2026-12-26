#!/usr/bin/env python3
"""
sfci Python 3.12+ end-to-end recorder and CLI bridge.

Captures per-test:
  1. Executed functions via sys.monitoring (PY_START + PY_RESUME + DISABLE) with dynamic
     tool-id probing and symlink-normalized co_filename resolution.
  2. Import-time and fixture-setup function edges, assets, env reads, and dir reads.
  3. Per-file transitive import graph resolved against git_root and all sys.path roots
     inside git_root (supporting src/ layouts).
  4. functools.lru_cache / functools.cache hit replay using a frame stack + restart_events().
  5. Non-code files, stat/Path.exists() (including ENOENT negative deps), symlinks (readlink),
     and sqlite3.connect DB files.
  6. Directory listings via os.listdir() / os.scandir() (ignoring __pycache__ and root '.').
  7. Keyed HMAC digests for non-secret env vars (both os.environ and os.environb) with
     non-reversible hmacKeyFingerprint (NEVER writes SFCI_HMAC_KEY to graph.json).
  8. Outbound sockets, subprocesses, os.system, and forks auto-mark tests unskippable.
"""
from __future__ import annotations

import ast
import asyncio
import builtins
import functools
import hashlib
import hmac
import importlib
import inspect
import json
import os
import platform
import re
import secrets
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Callable

from .hasher import hash_python_source, sha16

SFCI_SRC_DIR = Path(__file__).resolve().parents[3]
CLI_SCRIPT = SFCI_SRC_DIR / "cli.ts"
SECRET_PATTERNS_PATH = SFCI_SRC_DIR / "domain" / "secret-patterns.json"

SECRET_ENV_PATTERNS = [
    re.compile(p, re.IGNORECASE)
    for p in json.loads(SECRET_PATTERNS_PATH.read_text(encoding="utf-8"))
]

# Pytest / terminal / sfci internal env vars that are harness noise, not app inputs
IGNORED_ENV_KEYS = {
    "COLUMNS",
    "LINES",
    "PYTEST_CURRENT_TEST",
    "PYTEST_ADDOPTS",
    "PYTEST_VERSION",
    "TERM",
    "NO_COLOR",
    "FORCE_COLOR",
    "CLICOLOR",
    "CLICOLOR_FORCE",
    "PYTHONDONTWRITEBYTECODE",
    "PYTHONPATH",
    "PY_COLORS",
    "PYTHON_COLORS",
    "PY_IGNORE_IMPORTMISMATCH",
    "PYREPL_TRACE",
    "SFCI_HMAC_KEY",
    "SFCI_GIT_ROOT",
    "SFCI_REPO_ROOT",
    "SFCI_DISABLE_STRACE",
    "SFCI_DEFAULT_BRANCH",
}

IGNORED_ENV_PREFIXES = (
    "SFCI_INPUT_",
    "SFCI_STRACE_",
    "SFCI_VITEST_",
    "SFCI_NODE_",
    "PYTEST_",
)


def is_secret_env_key(name: str) -> bool:
    return any(p.search(name) for p in SECRET_ENV_PATTERNS)


def hmac_env_value(hmac_key: str, value: str | None) -> str | None:
    if value is None:
        return None
    return hmac.new(hmac_key.encode("utf-8"), value.encode("utf-8"), hashlib.sha256).hexdigest()[:32]


def hmac_key_fingerprint(hmac_key: str) -> str:
    if not hmac_key:
        return ""
    return hashlib.sha256(f"sfci-hmac-key-fingerprint:{hmac_key}".encode("utf-8")).hexdigest()[:16]


def get_git_root(scope_root: Path) -> Path:
    try:
        out = subprocess.check_output(
            ["git", "rev-parse", "--show-toplevel"],
            cwd=str(scope_root),
            stderr=subprocess.DEVNULL,
            text=True,
        ).strip()
        if out:
            return Path(out).resolve()
    except Exception:
        pass
    return scope_root.resolve()


def get_git_head(repo_root: Path) -> str:
    try:
        out = subprocess.check_output(
            ["git", "rev-parse", "HEAD"],
            cwd=str(repo_root),
            stderr=subprocess.DEVNULL,
            text=True,
        ).strip()
        return out or "NO_GIT_HEAD"
    except Exception:
        return "NO_GIT_HEAD"


IGNORED_DIR_ENTRIES = {"__pycache__", ".pytest_cache", ".git", ".sfci"}


def hash_dir_listing(dir_path: Path) -> str:
    if not dir_path.exists() or not dir_path.is_dir():
        return "MISSING"
    entries = sorted(
        e.name
        for e in os.scandir(dir_path)
        if e.name not in IGNORED_DIR_ENTRIES and not e.name.endswith(".pyc")
    )
    return sha16("\n".join(entries))


def hash_raw_file(path: Path) -> str:
    try:
        os.lstat(path)
    except OSError:
        return "MISSING"
    if os.path.islink(path):
        target = os.readlink(path)
        try:
            resolved_content = hashlib.sha256(path.read_bytes()).hexdigest()[:16]
        except OSError:
            resolved_content = "DANGLING"
        return sha16(f"SYMLINK:{target}:{resolved_content}")
    if not path.is_file():
        return "NOT_A_FILE"
    return hashlib.sha256(path.read_bytes()).hexdigest()[:16]


def _is_excluded_rel(rel: str) -> bool:
    wrapped = f"/{rel}/"
    return (
        "/__pycache__/" in wrapped
        or "/.git/" in wrapped
        or "/.sfci/" in wrapped
        or "/.pytest_cache/" in wrapped
        or "/.venv/" in wrapped
        or "/venv/" in wrapped
        or "/site-packages/" in wrapped
        or "/node_modules/" in wrapped
    )


def _normalized_arch() -> str:
    m = platform.machine().lower()
    if m in ("x86_64", "amd64"):
        return "x64"
    if m in ("aarch64", "arm64"):
        return "arm64"
    if m in ("i386", "i686", "x86"):
        return "ia32"
    return m or "unknown"


def scrub_secret_values_in_graph(graph: dict) -> dict:
    """Redact any non-trivial secret-matching env var values from persisted graph metadata/test IDs."""
    secret_vals: list[str] = []
    for k, v in os.environ.items():
        if not v or len(v) < 6:
            continue
        if k == "SFCI_HMAC_KEY" or is_secret_env_key(k):
            secret_vals.append(v)
    if not secret_vals:
        return graph
    # Sort longest-first to avoid partial substring replacement issues
    secret_vals = sorted(set(secret_vals), key=len, reverse=True)

    def redact_str(text: str) -> tuple[str, bool]:
        changed = False
        out = text
        for sv in secret_vals:
            if sv in out:
                out = out.replace(sv, f"<redacted:{sha16(sv)[:8]}>")
                changed = True
        return out, changed

    for t in graph.get("tests", []):
        new_id, c1 = redact_str(t.get("id", ""))
        new_name, c2 = redact_str(t.get("name", ""))
        if c1 or c2:
            t["id"] = new_id
            t["name"] = new_name
            t["unskippable"] = True
    return graph


def _find_state_mutator_qualnames(path: Path) -> set[str]:
    """Identify functions in a Python file that mutate module-level/shared state or return closures."""
    try:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    except (OSError, SyntaxError, UnicodeDecodeError):
        return set()

    module_globals: set[str] = set()
    for stmt in tree.body:
        if isinstance(stmt, ast.Assign):
            for target in stmt.targets:
                if isinstance(target, ast.Name):
                    module_globals.add(target.id)
        elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
            module_globals.add(stmt.target.id)

    mutator_methods = {
        "append",
        "extend",
        "update",
        "setdefault",
        "pop",
        "popitem",
        "clear",
        "add",
        "remove",
        "discard",
        "insert",
    }
    mutators: set[str] = set()

    def fn_mutates_state(fn_node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
        for node in ast.walk(fn_node):
            if node is fn_node:
                continue
            if isinstance(node, ast.Global):
                return True
            if isinstance(node, (ast.Assign, ast.AugAssign)):
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                for t in targets:
                    if isinstance(t, (ast.Subscript, ast.Attribute)) and isinstance(t.value, ast.Name):
                        if t.value.id in module_globals:
                            return True
            if isinstance(node, ast.Call):
                if isinstance(node.func, ast.Name) and node.func.id == "setattr":
                    return True
                if (
                    isinstance(node.func, ast.Attribute)
                    and node.func.attr in mutator_methods
                    and isinstance(node.func.value, ast.Name)
                    and node.func.value.id in module_globals
                ):
                    return True
        return False

    def walk_defs(node: ast.AST, prefix: str = "") -> None:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                qual = f"{prefix}.{child.name}" if prefix else child.name
                if fn_mutates_state(child):
                    mutators.add(qual)
                walk_defs(child, f"{qual}.<locals>")
            elif isinstance(child, ast.ClassDef):
                qual = f"{prefix}.{child.name}" if prefix else child.name
                walk_defs(child, qual)
            else:
                walk_defs(child, prefix)

    walk_defs(tree)
    return mutators


def _sys_path_roots_in_repo(git_root: Path) -> list[Path]:
    """Return all sys.path directories (plus git_root and git_root/src) inside git_root."""
    roots: list[Path] = [git_root]
    src_dir = git_root / "src"
    if src_dir.is_dir():
        roots.append(src_dir)
    root_str = str(git_root)
    for raw in sys.path:
        if not raw:
            continue
        try:
            p = Path(raw).resolve()
            p_str = str(p)
            if (p_str == root_str or p_str.startswith(root_str + os.sep)) and p.is_dir():
                rel = p_str[len(root_str) + 1 :].replace("\\", "/") if p_str != root_str else ""
                if rel and _is_excluded_rel(rel):
                    continue
                if p not in roots:
                    roots.append(p)
        except OSError:
            continue
    return roots


def compute_transitive_imports(git_root: Path, start_rel: str) -> set[str]:
    """Compute repo-local Python modules transitively imported by start_rel via static AST."""
    visited: set[str] = set()
    queue: list[str] = [start_rel]
    git_root = git_root.resolve()
    search_roots = _sys_path_roots_in_repo(git_root)

    def resolve_module_name(mod_name: str, current_rel: str, level: int) -> list[str]:
        parts = [p for p in mod_name.split(".") if p] if mod_name else []
        if level > 0:
            cur_dir = Path(current_rel).parent
            for _ in range(level - 1):
                cur_dir = cur_dir.parent
            bases = [git_root / cur_dir]
        else:
            bases = search_roots

        found: list[str] = []
        for base in bases:
            candidates: list[Path] = []
            if parts:
                target = base.joinpath(*parts)
                candidates.append(target.with_suffix(".py"))
                candidates.append(target / "__init__.py")
                for i in range(1, len(parts)):
                    candidates.append(base.joinpath(*parts[:i]) / "__init__.py")
            elif level > 0:
                candidates.append(base / "__init__.py")
            for c in candidates:
                if c.is_file():
                    try:
                        rel_found = str(c.resolve().relative_to(git_root)).replace("\\", "/")
                        if not _is_excluded_rel(rel_found) and rel_found not in found:
                            found.append(rel_found)
                    except ValueError:
                        pass
        return found

    while queue:
        rel = queue.pop()
        if rel in visited:
            continue
        visited.add(rel)
        full = git_root / rel
        if not full.is_file():
            continue
        try:
            tree = ast.parse(full.read_text(encoding="utf-8"), filename=rel)
        except (OSError, SyntaxError, UnicodeDecodeError):
            continue
        for node in ast.walk(tree):
            targets: list[str] = []
            if isinstance(node, ast.Import):
                for alias in node.names:
                    targets.extend(resolve_module_name(alias.name, rel, 0))
            elif isinstance(node, ast.ImportFrom):
                base_mod = node.module or ""
                targets.extend(resolve_module_name(base_mod, rel, node.level))
                for alias in node.names:
                    if alias.name != "*":
                        sub = f"{base_mod}.{alias.name}" if base_mod else alias.name
                        targets.extend(resolve_module_name(sub, rel, node.level))
            for t in targets:
                if t not in visited:
                    queue.append(t)

    visited.discard(start_rel)
    return visited


_AUDIT_HOOK_INSTALLED = False
_ACTIVE_TRACER: PythonTracer | None = None


def _global_audit_hook(event: str, args: tuple) -> None:
    tracer = _ACTIVE_TRACER
    if tracer is not None and tracer._active:
        tracer._on_audit(event, args)


def _ensure_audit_hook_installed() -> None:
    global _AUDIT_HOOK_INSTALLED
    if not _AUDIT_HOOK_INSTALLED:
        sys.addaudithook(_global_audit_hook)
        _AUDIT_HOOK_INSTALLED = True


def _acquire_monitoring_tool_id() -> int:
    for tid in (3, 4, 5, 2, 1, 0):
        if sys.monitoring.get_tool(tid) is None:
            try:
                sys.monitoring.use_tool_id(tid, "sfci-py")
                return tid
            except ValueError:
                continue
    raise RuntimeError("No free sys.monitoring tool_id available for sfci")


def _new_dep_frame() -> dict[str, Any]:
    return {
        "funcs": set(),
        "assets": set(),
        "dirs": set(),
        "env": set(),
        "unskippable": False,
    }


class PythonTracer:
    """Drop-in per-test dependency recorder for Python 3.12+."""

    def __init__(self, scope_root: Path, git_root: Path | None = None):
        self.scope_root = scope_root.resolve()
        self.repo_root = (git_root or get_git_root(self.scope_root)).resolve()
        self.root_str = str(self.repo_root)
        self._active = False
        self._in_collection = False
        self._in_hook = False
        self._tool_id: int | None = None
        self._filename_cache: dict[str, str | None] = {}
        self._mutator_cache: dict[str, set[str]] = {}
        self._module_mutator_edges: dict[str, dict[str, Any]] = {}
        self._lru_dep_cache: dict[tuple[int, Any], dict[str, Any]] = {}
        self._dep_frame_stack: list[dict[str, Any]] = []

        self._current_funcs: set[tuple[str, str]] = set()
        self._current_assets: set[str] = set()
        self._current_dirs: set[str] = set()
        self._current_env: set[str] = set()
        self._current_unskippable = False

        self._orig_hooks: dict[str, Any] = {}
        self._hooks_installed = False

    def push_dep_frame(self) -> dict[str, Any]:
        frame = _new_dep_frame()
        self._dep_frame_stack.append(frame)
        return frame

    def pop_dep_frame(self) -> dict[str, Any]:
        return self._dep_frame_stack.pop()

    def _add_func(self, edge: tuple[str, str]) -> None:
        self._current_funcs.add(edge)
        for frame in self._dep_frame_stack:
            frame["funcs"].add(edge)

    def _add_asset(self, rel: str) -> None:
        self._current_assets.add(rel)
        for frame in self._dep_frame_stack:
            frame["assets"].add(rel)

    def _add_dir(self, rel: str) -> None:
        # Never record repo root '.' during collection or pytest's own directory scans
        if rel == "." and self._in_collection:
            return
        self._current_dirs.add(rel)
        for frame in self._dep_frame_stack:
            frame["dirs"].add(rel)

    def _add_env(self, key: str) -> None:
        self._current_env.add(key)
        for frame in self._dep_frame_stack:
            frame["env"].add(key)

    def _mark_unskippable(self) -> None:
        self._current_unskippable = True
        for frame in self._dep_frame_stack:
            frame["unskippable"] = True

    def merge_dep_frame(self, frame: dict[str, Any]) -> None:
        self._current_funcs.update(frame["funcs"])
        self._current_assets.update(frame["assets"])
        self._current_dirs.update(frame["dirs"])
        self._current_env.update(frame["env"])
        if frame["unskippable"]:
            self._current_unskippable = True
        for parent in self._dep_frame_stack:
            parent["funcs"].update(frame["funcs"])
            parent["assets"].update(frame["assets"])
            parent["dirs"].update(frame["dirs"])
            parent["env"].update(frame["env"])
            if frame["unskippable"]:
                parent["unskippable"] = True

    def _rel(self, p: Path, *, resolve_symlinks: bool = True) -> str | None:
        try:
            if resolve_symlinks:
                target = p.resolve()
            else:
                target = Path(os.path.normpath(str(p if p.is_absolute() else (Path.cwd() / p))))
            t_str = str(target)
            if t_str == self.root_str:
                return "."
            if t_str.startswith(self.root_str + os.sep):
                rel = t_str[len(self.root_str) + 1 :].replace("\\", "/")
                if _is_excluded_rel(rel):
                    return None
                return rel
        except OSError:
            pass
        return None

    def _rel_code_filename(self, co_filename: str) -> str | None:
        cached = self._filename_cache.get(co_filename)
        if co_filename in self._filename_cache:
            return cached
        rel: str | None = None
        if co_filename and not co_filename.startswith("<"):
            try:
                t_str = os.path.realpath(co_filename)
                if t_str == self.root_str:
                    rel = "."
                elif t_str.startswith(self.root_str + os.sep):
                    cand = t_str[len(self.root_str) + 1 :].replace("\\", "/")
                    if not _is_excluded_rel(cand):
                        rel = cand
            except OSError:
                rel = None
        self._filename_cache[co_filename] = rel
        return rel

    def _record_env_key(self, key: Any) -> None:
        if not self._active:
            return
        if isinstance(key, bytes):
            key = key.decode("utf-8", "surrogateescape")
        if not isinstance(key, str):
            return
        if key in IGNORED_ENV_KEYS or key.startswith(IGNORED_ENV_PREFIXES):
            return
        if is_secret_env_key(key):
            self._mark_unskippable()
        else:
            self._add_env(key)

    def _on_audit(self, event: str, args: tuple) -> None:
        if event == "open":
            path_arg = args[0] if args else None
            if isinstance(path_arg, (str, bytes, os.PathLike)):
                p_str = path_arg.decode("utf-8", "ignore") if isinstance(path_arg, bytes) else path_arg
                p = Path(p_str)
                rel = self._rel(p, resolve_symlinks=False)
                if rel and rel != "." and not rel.endswith(".py"):
                    self._add_asset(rel)
                rel_res = self._rel(p, resolve_symlinks=True)
                if rel_res and rel_res != "." and not rel_res.endswith(".py"):
                    self._add_asset(rel_res)
        elif event in ("os.listdir", "os.scandir"):
            if self._in_collection:
                return
            path_arg = args[0] if args and args[0] is not None else "."
            if isinstance(path_arg, (str, bytes, os.PathLike)):
                p_str = path_arg.decode("utf-8", "ignore") if isinstance(path_arg, bytes) else path_arg
                rel = self._rel(Path(p_str), resolve_symlinks=True)
                if rel is not None and rel != ".":
                    self._add_dir(rel)
        elif event == "sqlite3.connect":
            db_arg = args[0] if args else None
            if isinstance(db_arg, (str, bytes, os.PathLike)):
                db_str = db_arg.decode("utf-8", "ignore") if isinstance(db_arg, bytes) else str(db_arg)
                if db_str != ":memory:" and not db_str.startswith("file::memory:"):
                    rel = self._rel(Path(db_str), resolve_symlinks=False)
                    if rel and rel != ".":
                        self._add_asset(rel)
                    else:
                        self._mark_unskippable()
        elif event in (
            "socket.connect",
            "subprocess.Popen",
            "os.system",
            "os.posix_spawn",
            "os.fork",
        ):
            self._mark_unskippable()

    def _on_py_event(self, code, offset):
        if self._active:
            rel = self._rel_code_filename(code.co_filename)
            if rel is not None:
                if rel.endswith(".py"):
                    self._add_func((rel, code.co_qualname))
                elif rel != ".":
                    self._add_asset(rel)
        return sys.monitoring.DISABLE

    def _get_mutator_qualnames(self, rel: str) -> set[str]:
        cached = self._mutator_cache.get(rel)
        if cached is not None:
            return cached
        found = _find_state_mutator_qualnames(self.repo_root / rel)
        self._mutator_cache[rel] = found
        return found

    def apply_prior_mutator_state(self, touched_mods: set[str], edges: dict[str, Any]) -> None:
        """Attribute previously executed module state-mutator edges to later tests touching those modules."""
        for mod in list(touched_mods):
            prior = self._module_mutator_edges.get(mod)
            if prior is None:
                continue
            edges["funcs"].update(prior["funcs"])
            edges["assets"].update(prior["assets"])
            edges["dirs"].update(prior["dirs"])
            edges["env"].update(prior["env"])
            if prior["unskippable"]:
                edges["unskippable"] = True

    def record_test_mutator_state(self, edges: dict[str, Any]) -> None:
        """Record module-level state mutators executed during a test for downstream tests."""
        mutated_mods: set[str] = set()
        for rel, qual in edges["funcs"]:
            if rel.endswith(".py") and qual in self._get_mutator_qualnames(rel):
                mutated_mods.add(rel)
        for mod in mutated_mods:
            bucket = self._module_mutator_edges.setdefault(mod, _new_dep_frame())
            bucket["funcs"].update(edges["funcs"])
            bucket["assets"].update(edges["assets"])
            bucket["dirs"].update(edges["dirs"])
            bucket["env"].update(edges["env"])
            if edges["unskippable"]:
                bucket["unskippable"] = True

    def _record_imported_module(self, mod: Any) -> None:
        if not self._active or mod is None:
            return
        mod_file = getattr(mod, "__file__", None)
        if isinstance(mod_file, str):
            rel = self._rel_code_filename(mod_file)
            if rel is not None and rel.endswith(".py"):
                self._add_func((rel, "<module>"))

    def install(self) -> None:
        global _ACTIVE_TRACER
        if self._hooks_installed:
            return
        _ensure_audit_hook_installed()
        _ACTIVE_TRACER = self

        tracer = self
        orig_import = builtins.__import__
        orig_import_module = importlib.import_module
        orig_getenv = os.getenv
        orig_getenvb = getattr(os, "getenvb", None)
        orig_env_getitem = os.environ.__class__.__getitem__
        orig_env_get = os.environ.__class__.get
        orig_env_contains = os.environ.__class__.__contains__
        orig_env_iter = os.environ.__class__.__iter__
        orig_env_copy = os.environ.__class__.copy
        orig_stat = os.stat
        orig_lstat = os.lstat
        orig_readlink = os.readlink
        orig_sock_send = socket.socket.send
        orig_sock_sendall = socket.socket.sendall
        orig_sock_recv = socket.socket.recv
        orig_sock_recv_into = socket.socket.recv_into
        orig_lru_cache = functools.lru_cache
        orig_cache = getattr(functools, "cache", None)

        self._orig_hooks = {
            "import": orig_import,
            "import_module": orig_import_module,
            "getenv": orig_getenv,
            "getenvb": orig_getenvb,
            "env_getitem": orig_env_getitem,
            "env_get": orig_env_get,
            "env_contains": orig_env_contains,
            "env_iter": orig_env_iter,
            "env_copy": orig_env_copy,
            "stat": orig_stat,
            "lstat": orig_lstat,
            "readlink": orig_readlink,
            "sock_send": orig_sock_send,
            "sock_sendall": orig_sock_sendall,
            "sock_recv": orig_sock_recv,
            "sock_recv_into": orig_sock_recv_into,
            "lru_cache": orig_lru_cache,
            "cache": orig_cache,
        }

        def hooked_import(name, globals=None, locals=None, fromlist=(), level=0):
            __tracebackhide__ = True
            mod = orig_import(name, globals, locals, fromlist, level)
            if tracer._active and not tracer._in_hook:
                tracer._in_hook = True
                try:
                    tracer._record_imported_module(mod)
                    if fromlist and hasattr(mod, "__name__"):
                        base_name = mod.__name__
                        for item in fromlist:
                            if isinstance(item, str) and item != "*":
                                sub = sys.modules.get(f"{base_name}.{item}")
                                if sub is not None:
                                    tracer._record_imported_module(sub)
                finally:
                    tracer._in_hook = False
            return mod

        def hooked_import_module(name, package=None):
            __tracebackhide__ = True
            mod = orig_import_module(name, package)
            if tracer._active and not tracer._in_hook:
                tracer._in_hook = True
                try:
                    tracer._record_imported_module(mod)
                finally:
                    tracer._in_hook = False
            return mod

        def hooked_getenv(key, default=None):
            tracer._record_env_key(key)
            return orig_getenv(key, default)

        def hooked_getenvb(key, default=None):
            tracer._record_env_key(key)
            return orig_getenvb(key, default)

        def hooked_env_getitem(env_self, key):
            tracer._record_env_key(key)
            return orig_env_getitem(env_self, key)

        def hooked_env_get(env_self, key, default=None):
            tracer._record_env_key(key)
            return orig_env_get(env_self, key, default)

        def hooked_env_contains(env_self, key):
            tracer._record_env_key(key)
            return orig_env_contains(env_self, key)

        def hooked_env_iter(env_self):
            if tracer._active:
                tracer._mark_unskippable()
            return orig_env_iter(env_self)

        def hooked_env_copy(env_self):
            if tracer._active:
                tracer._mark_unskippable()
            return orig_env_copy(env_self)

        def _record_stat_path(path_arg: Any, missing: bool) -> None:
            if not tracer._active or tracer._in_collection or not isinstance(path_arg, (str, bytes, os.PathLike)):
                return
            p_str = path_arg.decode("utf-8", "ignore") if isinstance(path_arg, bytes) else path_arg
            if isinstance(p_str, str) and p_str.startswith("/__sfci_test_"):
                return
            p = Path(p_str)
            rel = tracer._rel(p, resolve_symlinks=False)
            if not rel or rel == "." or rel.endswith(".py"):
                return
            if missing:
                parent = str(Path(rel).parent).replace("\\", "/")
                if parent != ".":
                    tracer._add_dir(parent)
                tracer._add_asset(rel)
            else:
                tracer._add_asset(rel)

        def hooked_stat(path, *args, **kwargs):
            try:
                res = orig_stat(path, *args, **kwargs)
                _record_stat_path(path, missing=False)
                return res
            except FileNotFoundError:
                _record_stat_path(path, missing=True)
                raise

        def hooked_lstat(path, *args, **kwargs):
            try:
                res = orig_lstat(path, *args, **kwargs)
                _record_stat_path(path, missing=False)
                return res
            except FileNotFoundError:
                _record_stat_path(path, missing=True)
                raise

        def hooked_readlink(path, *args, **kwargs):
            _record_stat_path(path, missing=False)
            return orig_readlink(path, *args, **kwargs)

        def hooked_sock_send(sock_self, *args, **kwargs):
            if tracer._active:
                tracer._mark_unskippable()
            return orig_sock_send(sock_self, *args, **kwargs)

        def hooked_sock_sendall(sock_self, *args, **kwargs):
            if tracer._active:
                tracer._mark_unskippable()
            return orig_sock_sendall(sock_self, *args, **kwargs)

        def hooked_sock_recv(sock_self, *args, **kwargs):
            if tracer._active:
                tracer._mark_unskippable()
            return orig_sock_recv(sock_self, *args, **kwargs)

        def hooked_sock_recv_into(sock_self, *args, **kwargs):
            if tracer._active:
                tracer._mark_unskippable()
            return orig_sock_recv_into(sock_self, *args, **kwargs)

        def hooked_lru_cache(maxsize=128, typed=False):
            if callable(maxsize) and isinstance(typed, bool):
                user_fn = maxsize
                return _wrap_cached_fn(user_fn, orig_lru_cache(maxsize=128, typed=typed)(user_fn))

            def decorator(user_fn):
                return _wrap_cached_fn(user_fn, orig_lru_cache(maxsize=maxsize, typed=typed)(user_fn))

            return decorator

        def _wrap_cached_fn(user_fn, cached_wrapper):
            fn_id = id(cached_wrapper)
            code = getattr(user_fn, "__code__", None)

            @functools.wraps(user_fn)
            def tracked(*args, **kwargs):
                if not tracer._active:
                    return cached_wrapper(*args, **kwargs)
                if code is not None:
                    rel = tracer._rel_code_filename(code.co_filename)
                    if rel is not None and rel.endswith(".py"):
                        tracer._add_func((rel, code.co_qualname))
                before_hits = cached_wrapper.cache_info().hits
                # Frame stack + restart_events() captures ALL sub-dependencies even if a helper
                # already ran earlier in the same test!
                frame = tracer.push_dep_frame()
                sys.monitoring.restart_events()
                try:
                    result = cached_wrapper(*args, **kwargs)
                finally:
                    tracer.pop_dep_frame()
                after_hits = cached_wrapper.cache_info().hits
                cache_key = (fn_id, args, tuple(sorted(kwargs.items()))) if kwargs else (fn_id, args)
                try:
                    hash(cache_key)
                except TypeError:
                    cache_key = (fn_id, None)
                if after_hits == before_hits:
                    tracer._lru_dep_cache[cache_key] = frame
                else:
                    recorded = tracer._lru_dep_cache.get(cache_key)
                    if recorded:
                        tracer.merge_dep_frame(recorded)
                return result

            tracked.cache_info = cached_wrapper.cache_info
            tracked.cache_clear = cached_wrapper.cache_clear
            tracked.cache_parameters = cached_wrapper.cache_parameters
            tracked.__wrapped__ = user_fn
            return tracked

        builtins.__import__ = hooked_import
        importlib.import_module = hooked_import_module
        os.getenv = hooked_getenv
        if orig_getenvb is not None:
            os.getenvb = hooked_getenvb
        # os.environ and os.environb share os._Environ as their class!
        os.environ.__class__.__getitem__ = hooked_env_getitem
        os.environ.__class__.get = hooked_env_get
        os.environ.__class__.__contains__ = hooked_env_contains
        os.environ.__class__.__iter__ = hooked_env_iter
        os.environ.__class__.copy = hooked_env_copy
        os.stat = hooked_stat
        os.lstat = hooked_lstat
        os.readlink = hooked_readlink
        socket.socket.send = hooked_sock_send
        socket.socket.sendall = hooked_sock_sendall
        socket.socket.recv = hooked_sock_recv
        socket.socket.recv_into = hooked_sock_recv_into
        functools.lru_cache = hooked_lru_cache
        if orig_cache is not None:
            functools.cache = lambda user_fn: hooked_lru_cache(maxsize=None)(user_fn)

        self._tool_id = _acquire_monitoring_tool_id()
        events = sys.monitoring.events.PY_START | sys.monitoring.events.PY_RESUME
        sys.monitoring.register_callback(self._tool_id, sys.monitoring.events.PY_START, self._on_py_event)
        sys.monitoring.register_callback(self._tool_id, sys.monitoring.events.PY_RESUME, self._on_py_event)
        sys.monitoring.set_events(self._tool_id, events)
        self._hooks_installed = True

    def uninstall(self) -> None:
        global _ACTIVE_TRACER
        self._active = False
        if not self._hooks_installed:
            return
        if _ACTIVE_TRACER is self:
            _ACTIVE_TRACER = None
        if self._tool_id is not None:
            sys.monitoring.set_events(self._tool_id, 0)
            sys.monitoring.register_callback(self._tool_id, sys.monitoring.events.PY_START, None)
            sys.monitoring.register_callback(self._tool_id, sys.monitoring.events.PY_RESUME, None)
            sys.monitoring.free_tool_id(self._tool_id)
            self._tool_id = None

        h = self._orig_hooks
        builtins.__import__ = h["import"]
        importlib.import_module = h["import_module"]
        os.getenv = h["getenv"]
        if h["getenvb"] is not None:
            os.getenvb = h["getenvb"]
        os.environ.__class__.__getitem__ = h["env_getitem"]
        os.environ.__class__.get = h["env_get"]
        os.environ.__class__.__contains__ = h["env_contains"]
        os.environ.__class__.__iter__ = h["env_iter"]
        os.environ.__class__.copy = h["env_copy"]
        os.stat = h["stat"]
        os.lstat = h["lstat"]
        os.readlink = h["readlink"]
        socket.socket.send = h["sock_send"]
        socket.socket.sendall = h["sock_sendall"]
        socket.socket.recv = h["sock_recv"]
        socket.socket.recv_into = h["sock_recv_into"]
        functools.lru_cache = h["lru_cache"]
        if h["cache"] is not None:
            functools.cache = h["cache"]
        self._hooks_installed = False

    def reset_current(self) -> None:
        self._current_funcs = set()
        self._current_assets = set()
        self._current_dirs = set()
        self._current_env = set()
        self._current_unskippable = False

    def start_capture(self) -> None:
        sys.monitoring.restart_events()
        self._active = True

    def stop_capture(self) -> None:
        self._active = False

    def build_graph(
        self,
        recorded_tests: list[dict],
        referenced_sources: set[str],
        referenced_assets: set[str],
        referenced_dirs: set[str],
        referenced_env: set[str],
        referenced_test_files: set[str],
    ) -> dict:
        file_hashes = {}
        for rel in sorted(referenced_sources):
            if not rel.endswith(".py"):
                continue
            p = self.repo_root / rel
            if p.exists() and p.is_file():
                try:
                    file_hashes[rel] = hash_python_source(p.read_text(encoding="utf-8"), rel)
                except SyntaxError:
                    pass

        asset_hashes = {rel: hash_raw_file(self.repo_root / rel) for rel in sorted(referenced_assets)}
        dir_hashes = {rel: hash_dir_listing(self.repo_root / rel) for rel in sorted(referenced_dirs)}
        env_hmac_key = os.environ.get("SFCI_HMAC_KEY") or secrets.token_hex(16)
        safe_env_keys = sorted(k for k in referenced_env if not is_secret_env_key(k))
        env_snapshot = {k: hmac_env_value(env_hmac_key, os.environ.get(k)) for k in safe_env_keys}
        key_fp = hmac_key_fingerprint(env_hmac_key) if safe_env_keys else ""
        test_file_hashes = {rel: hash_raw_file(self.repo_root / rel) for rel in sorted(referenced_test_files)}

        arch = _normalized_arch()
        pytest_args_norm = os.environ.get("SFCI_INPUT_PYTEST_ARGS", "").strip()
        global_hashes: dict[str, str] = {
            "runtime:python": f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}",
            "runtime:os": sys.platform,
            "runtime:arch": arch,
            "config:pytest": pytest_args_norm,
        }
        search_dirs = [self.repo_root] if self.repo_root == self.scope_root else [self.repo_root, self.scope_root]
        for base_dir in search_dirs:
            for lock_name in ("pyproject.toml", "requirements.txt", "uv.lock", "poetry.lock", "setup.py", "setup.cfg"):
                lp = base_dir / lock_name
                if lp.is_file():
                    try:
                        rel_lock = str(lp.resolve().relative_to(self.repo_root)).replace("\\", "/")
                        global_hashes[rel_lock] = hash_raw_file(lp)
                    except ValueError:
                        pass

        scope_rel = "."
        try:
            rel_s = str(self.scope_root.relative_to(self.repo_root)).replace("\\", "/")
            scope_rel = rel_s or "."
        except ValueError:
            pass

        graph = {
            "version": 2,
            "language": "python",
            "baseCommit": get_git_head(self.repo_root),
            "hmacKeyFingerprint": key_fp,
            "meta": {
                "scope": scope_rel,
                "os": sys.platform,
                "arch": arch,
                "runtimeVersion": f"python-{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}",
                "adapterVersion": "0.4.0",
            },
            "globalHashes": global_hashes,
            "envSnapshot": env_snapshot,
            "dirHashes": dir_hashes,
            "fileHashes": file_hashes,
            "assetHashes": asset_hashes,
            "testFileHashes": test_file_hashes,
            "tests": recorded_tests,
        }
        return scrub_secret_values_in_graph(graph)

    def record_module(self, module_name: str, test_file: str) -> dict:
        return self._record_impl(module_name=module_name, test_file=test_file, tests=None)

    def record_tests(self, tests: list[tuple[str, str, Callable[[], Any]]]) -> dict:
        return self._record_impl(module_name=None, test_file=None, tests=tests)

    def _record_impl(
        self,
        module_name: str | None,
        test_file: str | None,
        tests: list[tuple[str, str, Callable[[], Any]]] | None,
    ) -> dict:
        recorded_tests = []
        referenced_sources: set[str] = set()
        referenced_assets: set[str] = set()
        referenced_dirs: set[str] = set()
        referenced_env: set[str] = set()
        referenced_test_files: set[str] = set()

        import_funcs: set[tuple[str, str]] = set()
        import_assets: set[str] = set()
        import_dirs: set[str] = set()
        import_env: set[str] = set()
        import_unskippable = False

        self.install()
        try:
            if module_name is not None and test_file is not None:
                self.reset_current()
                self.start_capture()
                try:
                    mod = importlib.import_module(module_name)
                finally:
                    self.stop_capture()
                import_funcs = set(self._current_funcs)
                import_assets = set(self._current_assets)
                import_dirs = set(self._current_dirs)
                import_env = set(self._current_env)
                import_unskippable = self._current_unskippable
                tests = [
                    (test_file, name, getattr(mod, name))
                    for name in sorted(dir(mod))
                    if name.startswith("test_") and callable(getattr(mod, name))
                ]

            transitive_cache: dict[str, set[str]] = {}
            for tfile, test_name, test_fn in tests or []:
                if tfile not in transitive_cache:
                    transitive_cache[tfile] = compute_transitive_imports(self.repo_root, tfile)

                self.reset_current()
                self._current_funcs.update(import_funcs)
                self._current_assets.update(import_assets)
                self._current_dirs.update(import_dirs)
                self._current_env.update(import_env)
                self._current_unskippable = import_unskippable

                self.start_capture()
                t0 = time.perf_counter()
                try:
                    if inspect.iscoroutinefunction(test_fn):
                        asyncio.run(test_fn())
                    else:
                        res = test_fn()
                        if inspect.iscoroutine(res):
                            asyncio.run(res)
                finally:
                    self.stop_capture()
                dur_ms = round((time.perf_counter() - t0) * 1000, 2)

                edges = {
                    "funcs": set(self._current_funcs),
                    "assets": set(self._current_assets),
                    "dirs": set(self._current_dirs),
                    "env": set(self._current_env),
                    "unskippable": self._current_unskippable,
                }
                touched_mods = set(transitive_cache[tfile]) | {f for f, _ in edges["funcs"]}
                touched_mods.discard(tfile)
                self.apply_prior_mutator_state(touched_mods, edges)
                self.record_test_mutator_state(edges)

                test_mods = set(transitive_cache[tfile]) | {f for f, _ in edges["funcs"]}
                test_mods.discard(tfile)
                prod_funcs = sorted(f"{f}::{q}" for f, q in edges["funcs"] if f != tfile)

                referenced_test_files.add(tfile)
                referenced_sources.update(test_mods)
                referenced_assets.update(edges["assets"])
                referenced_dirs.update(edges["dirs"])
                referenced_env.update(edges["env"])

                recorded_tests.append(
                    {
                        "id": f"{tfile}::{test_name}",
                        "file": tfile,
                        "name": test_name,
                        "durationMs": dur_ms,
                        "modules": sorted(test_mods),
                        "functions": prod_funcs,
                        "assets": sorted(edges["assets"]),
                        "envKeys": sorted(edges["env"]),
                        "dirReads": sorted(edges["dirs"]),
                        "unskippable": edges["unskippable"],
                    }
                )
        finally:
            self.uninstall()

        return self.build_graph(
            recorded_tests=recorded_tests,
            referenced_sources=referenced_sources,
            referenced_assets=referenced_assets,
            referenced_dirs=referenced_dirs,
            referenced_env=referenced_env,
            referenced_test_files=referenced_test_files,
        )


def select_via_cli(
    graph_path: Path,
    scope_root: Path,
    discovered_tests: list[dict] | None = None,
    env_overrides: dict[str, str] | None = None,
) -> dict:
    """Invoke the single canonical TypeScript selection CLI (src/cli.ts)."""
    with tempfile.TemporaryDirectory(prefix="sfci-cli-") as td:
        td_path = Path(td)
        cmd = [
            "node",
            str(CLI_SCRIPT),
            "select",
            "--graph",
            str(graph_path.resolve()),
            "--repo",
            str(scope_root.resolve()),
        ]
        if discovered_tests is not None:
            disc_path = td_path / "discovered.json"
            disc_path.write_text(json.dumps(discovered_tests), encoding="utf-8")
            cmd.extend(["--discovered", str(disc_path)])
        env = dict(os.environ)
        if env_overrides:
            env.update(env_overrides)
        out = subprocess.check_output(cmd, env=env, text=True)
        return json.loads(out)
