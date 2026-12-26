#!/usr/bin/env python3
"""
sfci Python 3.12+ end-to-end recorder and fail-open selector.

Captures per-test:
  1. Executed functions via sys.monitoring (PY_START + DISABLE)
  2. Module-load graph (<module> skeletons of every project module imported in the test process,
     closing import-time side effects, plugin registries, constants, and re-export swaps)
  3. Non-code files read via open() / Path.read_text()
  4. Directory listings via os.listdir() / os.scandir() (closing negative dependencies like new migrations)
  5. Environment variable keys read via os.environ / os.getenv
  6. Outbound socket connects via socket.socket.connect (auto-marks test unskippable!)
"""
from __future__ import annotations

import hashlib
import hmac
import importlib
import json
import os
import re
import secrets
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Callable

from hasher import hash_python_source, sha16

CLI_SCRIPT = Path(__file__).resolve().parents[2] / "cli.ts"

SECRET_ENV_PATTERNS = [
    re.compile(p, re.IGNORECASE)
    for p in (
        r"secret",
        r"token",
        r"password",
        r"passwd",
        r"api[_-]?key",
        r"private[_-]?key",
        r"access[_-]?key",
        r"auth",
        r"credential",
        r"cookie",
        r"session",
        r"^aws_",
        r"^gcp_",
        r"^azure_",
        r"^github_",
        r"^stripe_",
        r"^openai_",
        r"^anthropic_",
        r"^database_url$",
        r"^redis_url$",
        r"^pgpassword$",
    )
]


def is_secret_env_key(name: str) -> bool:
    return any(p.search(name) for p in SECRET_ENV_PATTERNS)


def hmac_env_value(hmac_key: str, value: str | None) -> str | None:
    if value is None:
        return None
    return hmac.new(hmac_key.encode("utf-8"), value.encode("utf-8"), hashlib.sha256).hexdigest()[:32]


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
        st = os.lstat(path)
    except OSError:
        return "MISSING"
    if os.path.islink(path):
        target = os.readlink(path)
        try:
            resolved_content = sha16(path.read_bytes().decode("latin1"))
        except OSError:
            resolved_content = "DANGLING"
        return sha16(f"SYMLINK:{target}:{resolved_content}")
    if not path.is_file():
        return "NOT_A_FILE"
    return hashlib.sha256(path.read_bytes()).hexdigest()[:16]


class PythonTracer:
    """Drop-in per-test dependency recorder for Python 3.12+."""

    TOOL_ID = 3

    def __init__(self, repo_root: Path):
        self.repo_root = repo_root.resolve()
        self.root_str = str(self.repo_root)
        self._current_funcs: set[tuple[str, str]] = set()
        self._current_assets: set[str] = set()
        self._current_dirs: set[str] = set()
        self._current_env: set[str] = set()
        self._current_unskippable = False

    def _rel(self, p: Path) -> str | None:
        try:
            resolved = p.resolve()
            if str(resolved).startswith(self.root_str + os.sep) or str(resolved) == self.root_str:
                rel = str(resolved.relative_to(self.repo_root)).replace("\\", "/")
                if "/__pycache__/" in f"/{rel}/" or rel.startswith(".git/"):
                    return None
                return rel
        except OSError:
            pass
        return None

    def _loaded_project_modules(self) -> set[str]:
        mods: set[str] = set()
        for mod in list(sys.modules.values()):
            fn = getattr(mod, "__file__", None)
            if not fn or not isinstance(fn, str):
                continue
            rel = self._rel(Path(fn))
            if rel and rel.endswith(".py"):
                mods.add(rel)
        return mods

    def record_module(self, module_name: str, test_file: str) -> dict:
        """Import test module WITH audit/env hooks active so import-time IO/env/dir reads are captured,
        then record every test_* function in that module."""
        return self._record_impl(module_name=module_name, test_file=test_file, tests=None)

    def record_tests(self, tests: list[tuple[str, str, Callable[[], None]]]) -> dict:
        """
        tests: list of (test_file_rel, test_name, test_fn)
        Returns a full DependencyGraph dict.
        """
        return self._record_impl(module_name=None, test_file=None, tests=tests)

    def _record_impl(
        self,
        module_name: str | None,
        test_file: str | None,
        tests: list[tuple[str, str, Callable[[], None]]] | None,
    ) -> dict:
        orig_getenv = os.getenv
        orig_env_getitem = os.environ.__class__.__getitem__
        orig_env_get = os.environ.__class__.get
        orig_env_contains = os.environ.__class__.__contains__

        tracer = self
        active = False

        def audit_hook(event: str, args: tuple) -> None:
            if not active:
                return
            if event == "open":
                path_arg = args[0] if args else None
                if isinstance(path_arg, (str, bytes, os.PathLike)):
                    p_str = path_arg.decode("utf-8", "ignore") if isinstance(path_arg, bytes) else path_arg
                    rel = tracer._rel(Path(p_str))
                    if rel and not rel.endswith(".py"):
                        tracer._current_assets.add(rel)
            elif event in ("os.listdir", "os.scandir"):
                path_arg = args[0] if args and args[0] is not None else "."
                if isinstance(path_arg, (str, bytes, os.PathLike)):
                    p_str = path_arg.decode("utf-8", "ignore") if isinstance(path_arg, bytes) else path_arg
                    rel = tracer._rel(Path(p_str))
                    if rel is not None:
                        tracer._current_dirs.add(rel)
            elif event in ("socket.connect", "subprocess.Popen"):
                tracer._current_unskippable = True

        sys.addaudithook(audit_hook)

        def hooked_getenv(key, default=None):
            if active and isinstance(key, str):
                tracer._current_env.add(key)
            return orig_getenv(key, default)

        def hooked_env_getitem(env_self, key):
            if active and isinstance(key, str):
                tracer._current_env.add(key)
            return orig_env_getitem(env_self, key)

        def hooked_env_get(env_self, key, default=None):
            if active and isinstance(key, str):
                tracer._current_env.add(key)
            return orig_env_get(env_self, key, default)

        def hooked_env_contains(env_self, key):
            if active and isinstance(key, str):
                tracer._current_env.add(key)
            return orig_env_contains(env_self, key)

        def on_py_start(code, offset):
            fn = code.co_filename
            if fn.startswith(tracer.root_str + os.sep):
                rel = fn[len(tracer.root_str) + 1 :].replace("\\", "/")
                if "/__pycache__/" not in f"/{rel}/":
                    tracer._current_funcs.add((rel, code.co_qualname))
            return sys.monitoring.DISABLE

        os.getenv = hooked_getenv
        os.environ.__class__.__getitem__ = hooked_env_getitem
        os.environ.__class__.get = hooked_env_get
        os.environ.__class__.__contains__ = hooked_env_contains

        sys.monitoring.use_tool_id(self.TOOL_ID, "sfci-py")
        sys.monitoring.register_callback(self.TOOL_ID, sys.monitoring.events.PY_START, on_py_start)
        sys.monitoring.set_events(self.TOOL_ID, sys.monitoring.events.PY_START)

        recorded_tests = []
        referenced_sources: set[str] = set()
        referenced_assets: set[str] = set()
        referenced_dirs: set[str] = set()
        referenced_env: set[str] = set()
        referenced_test_files: set[str] = set()

        import_assets: set[str] = set()
        import_dirs: set[str] = set()
        import_env: set[str] = set()
        import_unskippable = False

        try:
            if module_name is not None and test_file is not None:
                self._current_funcs = set()
                self._current_assets = set()
                self._current_dirs = set()
                self._current_env = set()
                self._current_unskippable = False
                active = True
                try:
                    mod = importlib.import_module(module_name)
                finally:
                    active = False
                import_assets = set(self._current_assets)
                import_dirs = set(self._current_dirs)
                import_env = set(self._current_env)
                import_unskippable = self._current_unskippable
                tests = [
                    (test_file, name, getattr(mod, name))
                    for name in sorted(dir(mod))
                    if name.startswith("test_") and callable(getattr(mod, name))
                ]

            loaded_mods = self._loaded_project_modules()
            for tfile, test_name, test_fn in tests or []:
                self._current_funcs = set()
                self._current_assets = set(import_assets)
                self._current_dirs = set(import_dirs)
                self._current_env = set(import_env)
                self._current_unskippable = import_unskippable

                sys.monitoring.restart_events()
                active = True
                t0 = time.perf_counter()
                try:
                    test_fn()
                finally:
                    active = False
                dur_ms = round((time.perf_counter() - t0) * 1000, 2)

                test_mods = set(loaded_mods) | {f for f, _ in self._current_funcs}
                test_mods.discard(tfile)
                prod_funcs = sorted(f"{f}::{q}" for f, q in self._current_funcs if f != tfile)

                referenced_test_files.add(tfile)
                referenced_sources.update(test_mods)
                referenced_assets.update(self._current_assets)
                referenced_dirs.update(self._current_dirs)
                referenced_env.update(self._current_env)

                recorded_tests.append(
                    {
                        "id": f"{tfile}::{test_name}",
                        "file": tfile,
                        "name": test_name,
                        "durationMs": dur_ms,
                        "modules": sorted(test_mods),
                        "functions": prod_funcs,
                        "assets": sorted(self._current_assets),
                        "envKeys": sorted(self._current_env),
                        "dirReads": sorted(self._current_dirs),
                        "unskippable": self._current_unskippable,
                    }
                )
        finally:
            active = False
            sys.monitoring.set_events(self.TOOL_ID, 0)
            sys.monitoring.register_callback(self.TOOL_ID, sys.monitoring.events.PY_START, None)
            sys.monitoring.free_tool_id(self.TOOL_ID)
            os.getenv = orig_getenv
            os.environ.__class__.__getitem__ = orig_env_getitem
            os.environ.__class__.get = orig_env_get
            os.environ.__class__.__contains__ = orig_env_contains

        file_hashes = {}
        for rel in sorted(referenced_sources):
            p = self.repo_root / rel
            if p.exists():
                file_hashes[rel] = hash_python_source(p.read_text(encoding="utf-8"), rel)

        asset_hashes = {rel: hash_raw_file(self.repo_root / rel) for rel in sorted(referenced_assets)}
        dir_hashes = {rel: hash_dir_listing(self.repo_root / rel) for rel in sorted(referenced_dirs)}
        env_hmac_key = os.environ.get("SFCI_HMAC_KEY") or secrets.token_hex(16)
        safe_env_keys = sorted(k for k in referenced_env if not is_secret_env_key(k))
        env_snapshot = {k: hmac_env_value(env_hmac_key, os.environ.get(k)) for k in safe_env_keys}
        test_file_hashes = {rel: hash_raw_file(self.repo_root / rel) for rel in sorted(referenced_test_files)}

        global_hashes = {}
        for lock_name in ("pyproject.toml", "requirements.txt", "uv.lock", "poetry.lock"):
            lp = self.repo_root / lock_name
            if lp.exists():
                global_hashes[lock_name] = hash_raw_file(lp)

        return {
            "version": 2,
            "language": "python",
            "baseCommit": get_git_head(self.repo_root),
            "envHmacKey": env_hmac_key,
            "globalHashes": global_hashes,
            "envSnapshot": env_snapshot,
            "dirHashes": dir_hashes,
            "fileHashes": file_hashes,
            "assetHashes": asset_hashes,
            "testFileHashes": test_file_hashes,
            "tests": recorded_tests,
        }


def select_via_cli(
    graph: dict,
    repo_root: Path,
    discovered_tests: list[dict] | None = None,
    env_overrides: dict[str, str] | None = None,
) -> dict:
    """Invoke the single canonical TypeScript selection CLI (src/cli.ts)."""
    with tempfile.TemporaryDirectory(prefix="sfci-cli-") as td:
        td_path = Path(td)
        graph_path = td_path / "graph.json"
        graph_path.write_text(json.dumps(graph), encoding="utf-8")
        cmd = ["node", str(CLI_SCRIPT), "select", "--graph", str(graph_path), "--repo", str(repo_root.resolve())]
        if discovered_tests is not None:
            disc_path = td_path / "discovered.json"
            disc_path.write_text(json.dumps(discovered_tests), encoding="utf-8")
            cmd.extend(["--discovered", str(disc_path)])
        env = dict(os.environ)
        if env_overrides:
            env.update(env_overrides)
        out = subprocess.check_output(cmd, env=env, text=True)
        return json.loads(out)
