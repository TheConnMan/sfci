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
  8. Outbound sockets auto-mark tests unskippable. So do subprocesses, os.system, and forks
     unless strace is tracing them, in which case strace_tracer records what the child did.
"""
from __future__ import annotations

import ast
import builtins
import functools
import hashlib
import hmac
import importlib
import importlib.machinery
import importlib.util
import json
import os
import platform
import re
import secrets
import socket
import subprocess
import sys
import sysconfig
import tempfile
import threading
import types
import weakref
from pathlib import Path
from typing import Any

from .hasher import hash_python_source, hash_python_test_file, sha16

# Captured before any hooks are installed. The taint debug path must never
# be read through hooked os.environ during recording, or the lookup itself
# is recorded as a per-test env dependency (SFCI_DEBUG_TAINT).
_DEBUG_TAINT_PATH = os.environ.get("SFCI_DEBUG_TAINT")
# The environment sfci was started with, before any conftest or plugin edits os.environ.
_AMBIENT_ENV = {
    k.decode("utf-8", "replace"): v.decode("utf-8", "replace") for k, v in os.environb.items()
}
# True when a parent `strace -f` sees every syscall of this process and its children.
_STRACE_ACTIVE = os.environ.get("SFCI_STRACE_MARKERS") == "1"

SFCI_SRC_DIR = Path(__file__).resolve().parents[3]
CLI_SCRIPT = SFCI_SRC_DIR / "cli.ts"
SECRET_PATTERNS_PATH = SFCI_SRC_DIR / "domain" / "secret-patterns.json"

AMBIENT_NOISE_PATH = SFCI_SRC_DIR / "adapters" / "shared" / "ambient-env-noise.json"
_AMBIENT_NOISE = json.loads(AMBIENT_NOISE_PATH.read_text(encoding="utf-8"))

SECRET_ENV_PATTERNS = [
    re.compile(p, re.IGNORECASE)
    for p in json.loads(SECRET_PATTERNS_PATH.read_text(encoding="utf-8"))
]

# Pytest / terminal / sfci internal env vars that are harness noise, not app inputs
IGNORED_ENV_KEYS = {
    "COLUMNS",
    "LINES",
    "PYTEST_CURRENT_TEST",
    "PYTEST_VERSION",
    "PYTEST_XDIST_WORKER",
    "PYTEST_XDIST_WORKER_COUNT",
    "PYTEST_XDIST_TESTRUNUID",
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
    "SFCI_HMAC_TRACKED_ENV_KEYS",
    "SFCI_INPUT_HMAC_TRACKED_ENV_KEYS",
    "SFCI_GIT_ROOT",
    "SFCI_REPO_ROOT",
    "SFCI_SCOPE_ROOT",
    "SFCI_DISABLE_STRACE",
    "SFCI_DEFAULT_BRANCH",
    "SFCI_E2E",
    "SFCI_PW_WS_ENDPOINT",
    "UV_USE_IO_URING",
    # Ephemeral per-job GitHub Actions file-command paths probed internally by
    # Playwright/tools; never ignore repo-facing CI metadata like GITHUB_BASE_REF.
    "GITHUB_ARTIFACTS",
    "GITHUB_ARTIFACTS_LIST",
    "GITHUB_OUTPUT",
    "GITHUB_ENV",
    "GITHUB_PATH",
    "GITHUB_STATE",
    "GITHUB_STEP_SUMMARY",
}

IGNORED_ENV_PREFIXES = (
    "SFCI_INPUT_",
    "SFCI_STRACE_",
    "SFCI_TRACE_",
    "SFCI_VITEST_",
    "SFCI_NODE_",
)

# Benign interpreter/process/library runtime keys. Reads of these never become
# per-test envKeys and never taint a test. Their observed names are recorded in
# build_graph as globalHashes["env:<KEY>"] = sha16(value or "<unset>"), so a
# real change still fails open to run-all instead of being silently ignored.
# Secret-like keys are checked first and never enter this set.
RUNTIME_ENV_KEYS = {
    "HOME",
    "PATH",
    "USER",
    "LOGNAME",
    "SHELL",
    "PWD",
    "OLDPWD",
    "SHLVL",
    "_",
    "LANG",
    "LANGUAGE",
    "HOSTNAME",
    "TMPDIR",
    "TEMP",
    "TMP",
    "VIRTUAL_ENV",
    "CONDA_PREFIX",
    "PSYCOPG_IMPL",
    "PYTEST_DEBUG_TEMPROOT",
}

RUNTIME_ENV_PREFIXES = (
    "PYTHON",
    "_PYTHON_",
    "LC_",
    "XDG_",
    "PSYCOPG_",
)


def is_secret_env_key(name: str) -> bool:
    return any(p.search(name) for p in SECRET_ENV_PATTERNS)


_MIN_HMAC_KEY_BYTES = 32


def parse_hmac_tracked_env_keys(raw: str | None = None) -> set[str]:
    """Parse opt-in hmac-tracked-env-keys from SFCI_HMAC_TRACKED_ENV_KEYS or SFCI_INPUT_HMAC_TRACKED_ENV_KEYS."""
    if raw is None:
        val = (
            os.environ.get("SFCI_HMAC_TRACKED_ENV_KEYS")
            or os.environ.get("SFCI_INPUT_HMAC_TRACKED_ENV_KEYS")
            or ""
        )
    else:
        val = raw
    val = val.strip()
    if not val:
        return set()
    if val.startswith("["):
        try:
            parsed = json.loads(val)
            if isinstance(parsed, list):
                return {str(k).strip() for k in parsed if isinstance(k, str) and k.strip()}
        except json.JSONDecodeError:
            pass
    return {part.strip() for part in val.split(",") if part.strip()}


class SecretEnvProvenance:
    """Enforces strict secret-env provenance:
    - Never exempts any value equal to or containing any ambient env value.
    - Unknown provenance fails open (`secret-env`).
    - Supports opt-in `hmac-tracked-env-keys` requiring >= 32-byte `SFCI_HMAC_KEY`.
    - Full-env reads always stay unskippable (`full-env`).
    """

    def __init__(self, ambient_env: dict[str, str] | None = None) -> None:
        self._ambient: dict[str, str] = dict(_AMBIENT_ENV if ambient_env is None else ambient_env)
        self._synthesized: dict[str, str] = {}
        self._lock = threading.Lock()
        self._ambient_values: list[str] = []
        self._rebuild_ambient_needles()

    def _rebuild_ambient_needles(self) -> None:
        # Strict contract: never exempt any value equal to or containing ANY non-empty ambient env
        # value (excluding only OS/harness noise keys like SHLVL=1 or PYTHONDONTWRITEBYTECODE=1;
        # SFCI_HMAC_KEY and all app/secret env keys are always included).
        vals: set[str] = set()
        for k, v in self._ambient.items():
            if not v:
                continue
            if k != "SFCI_HMAC_KEY" and (
                k in IGNORED_ENV_KEYS
                or k.startswith(IGNORED_ENV_PREFIXES)
                or (k.startswith("GITHUB_ARTIFACTS_") and not is_secret_env_key(k))
                or k.startswith("SFCI_TRACE_")
                or k in RUNTIME_ENV_KEYS
                or k.startswith(RUNTIME_ENV_PREFIXES)
            ):
                continue
            vals.add(v)
        self._ambient_values = sorted(vals, key=len, reverse=True)

    def record_write(self, key: str, value: str, from_tracked_repo_file: bool) -> None:
        with self._lock:
            if from_tracked_repo_file:
                self._synthesized[key] = value
            else:
                self._synthesized.pop(key, None)

    def record_delete(self, key: str) -> None:
        with self._lock:
            self._synthesized.pop(key, None)

    def _matches_or_contains_ambient(self, key: str, value: str) -> bool:
        if not value:
            return False
        for amb_val in self._ambient_values:
            if value == amb_val or amb_val in value:
                return True
        return False

    def classify_secret_read(
        self,
        key: str,
        current_value: str | None,
        hmac_key: str | None = None,
        tracked_keys: set[str] | None = None,
    ) -> str:
        """Classify a repo read of a secret-matching env key.

        Returns one of:
          - "exempt": synthesized inside a tracked repo file and does not equal/contain any ambient value
          - "hmac_tracked": opt-in hmac-tracked-env-keys with >= 32-byte SFCI_HMAC_KEY
          - "unskippable": fail open (`secret-env`)
        """
        t_keys = parse_hmac_tracked_env_keys() if tracked_keys is None else tracked_keys
        h_key = os.environ.get("SFCI_HMAC_KEY", "") if hmac_key is None else hmac_key
        if key in t_keys and len(h_key.encode("utf-8")) >= _MIN_HMAC_KEY_BYTES:
            return "hmac_tracked"

        if current_value is None:
            return "unskippable"

        with self._lock:
            synth_val = self._synthesized.get(key)

        if synth_val is None or synth_val != current_value:
            return "unskippable"

        if self._matches_or_contains_ambient(key, current_value):
            return "unskippable"

        return "exempt"


# Synthetic envKeys entry carried by every test that ran an exec'd child process. Its digest
# covers the whole inherited environment. Must match AMBIENT_ENV_SENTINEL in shared/crypto.ts.
AMBIENT_ENV_SENTINEL = "__SFCI_AMBIENT_ENV__"


def ambient_env_material(env: dict[str, str] | None = None) -> tuple[str, list[str]]:
    """Return (canonical non-secret ambient env, ambient secret-like key names).

    Mirrors ambientEnvMaterial in shared/crypto.ts byte for byte. Secret-like variables contribute
    only their names, so a secret that first appears at select time still reruns the test.
    """
    source = _AMBIENT_ENV if env is None else env
    exact = set(_AMBIENT_NOISE["exact"])
    harness = tuple(_AMBIENT_NOISE["harnessPrefixes"])
    volatile = tuple(_AMBIENT_NOISE["volatilePrefixes"])
    parts: list[str] = []
    secret_keys: list[str] = []
    for key in sorted(source):
        if key in exact or key.startswith(harness):
            continue
        if is_secret_env_key(key):
            secret_keys.append(key)
            parts.append(f"{key}\0")
        elif not key.startswith(volatile):
            parts.append(f"{key}={source[key]}\0")
    return "".join(parts), secret_keys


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


IGNORED_DIR_ENTRIES = {
    "__pycache__",
    ".pytest_cache",
    ".git",
    ".sfci",
    "test-results",
    "playwright-report",
    "blob-report",
}

GITIGNORED_BUILD_DIR_NAMES = {
    "dist",
    "build",
    ".vite",
    ".turbo",
    ".next",
    ".nuxt",
    ".svelte-kit",
    ".parcel-cache",
    ".output",
    ".astro",
    "out",
    "coverage",
    ".nyc_output",
    "storybook-static",
    ".cache",
}


def _find_git_root_for_dir(start_dir: Path) -> Path | None:
    cur = start_dir.resolve()
    while True:
        if (cur / ".git").exists():
            return cur
        if cur.parent == cur:
            return None
        cur = cur.parent


def hash_dir_listing(dir_path: Path) -> str:
    if not dir_path.exists() or not dir_path.is_dir():
        return "MISSING"
    dirents = [
        e
        for e in os.scandir(dir_path)
        if e.name not in IGNORED_DIR_ENTRIES and not e.name.endswith(".pyc")
    ]
    build_candidates = [
        e for e in dirents if e.name in GITIGNORED_BUILD_DIR_NAMES and e.is_dir(follow_symlinks=False)
    ]
    excluded: set[str] = set()
    if build_candidates:
        git_root = _find_git_root_for_dir(dir_path)
        if git_root is not None:
            try:
                rel_dir = dir_path.resolve().relative_to(git_root.resolve()).as_posix()
            except ValueError:
                rel_dir = None
            if rel_dir is not None:
                rel_to_name = {
                    (e.name if rel_dir == "." else f"{rel_dir}/{e.name}"): e.name
                    for e in build_candidates
                }
                proc = subprocess.run(
                    ["git", "check-ignore", "--stdin", "-z"],
                    cwd=str(git_root),
                    input=("\0".join(f"{r}/" for r in rel_to_name) + "\0").encode("utf-8"),
                    capture_output=True,
                )
                if proc.returncode == 0 and proc.stdout:
                    ignored_rels = {
                        part.decode("utf-8", "surrogateescape").replace("\\", "/").rstrip("/")
                        for part in proc.stdout.split(b"\0")
                        if part
                    }
                    if ignored_rels:
                        ls_proc = subprocess.run(
                            ["git", "ls-files", "-z", "--", *sorted(ignored_rels)],
                            cwd=str(git_root),
                            capture_output=True,
                        )
                        tracked_rels: set[str] = set()
                        if ls_proc.returncode != 0:
                            tracked_rels.update(ignored_rels)
                        else:
                            for raw in ls_proc.stdout.split(b"\0"):
                                if not raw:
                                    continue
                                norm = raw.decode("utf-8", "surrogateescape").replace("\\", "/")
                                for r in ignored_rels:
                                    if norm == r or norm.startswith(f"{r}/"):
                                        tracked_rels.add(r)
                        for r in ignored_rels:
                            if r not in tracked_rels and r in rel_to_name:
                                excluded.add(rel_to_name[r])
    entries = sorted(e.name for e in dirents if e.name not in excluded)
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


import stat as _stat_mod
_ORIG_OS_STAT = os.stat
_VENV_DIR_CACHE: dict[tuple[str, str], bool] = {}


def _is_inside_venv_dir(repo_root: Path | str, rel: str) -> bool:
    root_str = str(repo_root)
    parts = rel.split("/")
    for i in range(1, len(parts) + 1):
        if parts[i - 1] not in (".venv", "venv"):
            continue
        prefix = "/".join(parts[:i])
        key = (root_str, prefix)
        cached = _VENV_DIR_CACHE.get(key)
        if cached is None:
            cand_dir = os.path.join(root_str, *parts[:i])
            cached = False
            try:
                st = _ORIG_OS_STAT(os.path.join(cand_dir, "pyvenv.cfg"))
                cached = _stat_mod.S_ISREG(st.st_mode)
            except OSError:
                pass
            if not cached:
                try:
                    st_c = _ORIG_OS_STAT(os.path.join(cand_dir, "conda-meta"))
                    cached = _stat_mod.S_ISDIR(st_c.st_mode)
                except OSError:
                    pass
            _VENV_DIR_CACHE[key] = cached
        if cached:
            return True
    return False


def _is_excluded_rel(rel: str, repo_root: Path | str | None = None) -> bool:
    wrapped = f"/{rel}/"
    if (
        "/__pycache__/" in wrapped
        or "/.git/" in wrapped
        or "/.sfci/" in wrapped
        or "/.pytest_cache/" in wrapped
        or "/site-packages/" in wrapped
        or "/node_modules/" in wrapped
    ):
        return True
    if repo_root is not None:
        return _is_inside_venv_dir(repo_root, rel)
    return "/.venv/" in wrapped or "/venv/" in wrapped


def _normalized_arch() -> str:
    m = platform.machine().lower()
    if m in ("x86_64", "amd64"):
        return "x64"
    if m in ("aarch64", "arm64"):
        return "arm64"
    if m in ("i386", "i686", "x86"):
        return "ia32"
    return m or "unknown"


_URL_CRED_RE = re.compile(r"://[^/\s@\"'\\]+:[^/\s@\"'\\]+@")


def _collect_secret_needles() -> list[tuple[str, set[str]]]:
    """Return (needle, env_key_names) pairs for all active secret-like env vars, longest first."""
    needles: dict[str, set[str]] = {}
    tracked_keys = parse_hmac_tracked_env_keys()
    for k, v in os.environ.items():
        if not v:
            continue
        if k in ("SFCI_HMAC_TRACKED_ENV_KEYS", "SFCI_INPUT_HMAC_TRACKED_ENV_KEYS"):
            continue
        is_hmac = k == "SFCI_HMAC_KEY"
        is_tracked = k in tracked_keys
        if not is_hmac and not is_tracked and not is_secret_env_key(k):
            continue
        # The HMAC key must never leak at any length. Tracked keys scrub values of length >= 3;
        # secret-named keys use a 5-character floor so 5-char tokens are scrubbed while common
        # 4-character placeholders like API_KEY=test do not break graph saving.
        min_len = 1 if is_hmac else (3 if is_tracked else 5)
        if len(v) < min_len:
            continue

        def add_variants(raw: str, key_name: str = k) -> None:
            for cand in (raw, json.dumps(raw)[1:-1], repr(raw)[1:-1]):
                if len(cand) >= min_len:
                    needles.setdefault(cand, set()).add(key_name)

        add_variants(v)
        if "\n" in v or "\r" in v:
            for line in v.splitlines():
                stripped = line.strip()
                if len(stripped) >= 8:
                    add_variants(stripped)

    return sorted(needles.items(), key=lambda kv: len(kv[0]), reverse=True)


def scrub_secret_values_in_graph(graph: dict) -> dict:
    """Redact secret-matching env values and URL credentials from persisted graph metadata/test IDs."""
    needles = _collect_secret_needles()
    tracked = (
        parse_hmac_tracked_env_keys()
        if len(os.environ.get("SFCI_HMAC_KEY", "").encode("utf-8")) >= _MIN_HMAC_KEY_BYTES
        else set()
    )
    st = graph.get("stringTable")

    def redact_str(text: str) -> tuple[str, bool, list[set[str]], bool]:
        changed = False
        matched_key_sets: list[set[str]] = []
        url_cred_redacted = False
        out = text
        for sv, key_names in needles:
            if sv in out:
                out = out.replace(sv, f"<redacted:{sha16(sv)[:8]}>")
                changed = True
                matched_key_sets.append(key_names)
        if _URL_CRED_RE.search(out):
            out = _URL_CRED_RE.sub("://<redacted>@", out)
            changed = True
            url_cred_redacted = True
        return out, changed, matched_key_sets, url_cred_redacted

    for t in graph.get("tests", []):
        new_id, c1, k1, u1 = redact_str(t.get("id", ""))
        new_name, c2, k2, u2 = redact_str(t.get("name", ""))
        if c1 or c2:
            t["id"] = new_id
            t["name"] = new_name
            # Preserve skippability ONLY when every redacted substring in the test ID/name
            # corresponds to an opt-in hmac-tracked-env-keys entry actually present in
            # this test's envKeys, and no URL credentials or untracked secrets were redacted.
            test_env_keys: set[str] = set()
            for item in t.get("envKeys") or ():
                if isinstance(item, str):
                    test_env_keys.add(item)
                elif isinstance(item, int) and isinstance(st, list) and 0 <= item < len(st):
                    test_env_keys.add(str(st[item]))
            tracked_and_recorded = tracked & test_env_keys
            matched_sets = k1 + k2
            all_accounted = (
                not (u1 or u2)
                and bool(matched_sets)
                and all(bool(ks) and ks <= tracked_and_recorded for ks in matched_sets)
            )
            if not all_accounted:
                t["unskippable"] = True
                if not t.get("unskippableReason"):
                    t["unskippableReason"] = "redacted-secret"

    global_hashes = graph.get("globalHashes")
    if isinstance(global_hashes, dict):
        for gk, gv in list(global_hashes.items()):
            if isinstance(gv, str):
                new_gv, c, _, _ = redact_str(gv)
                if c:
                    global_hashes[gk] = new_gv

    meta = graph.get("meta")
    if isinstance(meta, dict):
        for mk, mv in list(meta.items()):
            if isinstance(mv, str):
                new_mv, c, _, _ = redact_str(mv)
                if c:
                    meta[mk] = new_mv

    return graph


def find_leaked_secret_in_json(serialized: str) -> str | None:
    """Return the offending env key name (or 'URL_CREDENTIALS') if serialized JSON leaks a secret."""
    if _URL_CRED_RE.search(serialized):
        return "URL_CREDENTIALS"
    for sv, key_names in _collect_secret_needles():
        if sv in serialized:
            return sorted(key_names)[0]
    return None


_INTERNED_FIELDS = ("modules", "functions", "assets", "envKeys", "dirReads")
_OPTIONAL_INTERNED_FIELDS = ("dbReads", "dbWrites", "mutates")


def decode_graph_string_table(graph: dict) -> dict:
    """Resolve optional stringTable integer indices in test edge arrays back to strings in place."""
    table = graph.pop("stringTable", None)
    if not isinstance(table, list):
        return graph
    for t in graph.get("tests", []):
        for record in (t, t.get("mutatorEdges")) if isinstance(t, dict) else ():
            if not isinstance(record, dict):
                continue
            for field in (*_INTERNED_FIELDS, *_OPTIONAL_INTERNED_FIELDS):
                vals = record.get(field)
                if isinstance(vals, list):
                    record[field] = [
                        table[v] if isinstance(v, int) and 0 <= v < len(table) else v for v in vals
                    ]
    return graph


def encode_graph_string_table(graph: dict) -> dict:
    """Return a compact wire copy of graph with repeated test edge strings interned into stringTable."""
    table: list[str] = []
    index_map: dict[str, int] = {}

    def intern(val: str) -> int:
        idx = index_map.get(val)
        if idx is not None:
            return idx
        idx = len(table)
        table.append(val)
        index_map[val] = idx
        return idx

    def encode_edges(record: dict) -> dict:
        return {
            field: [intern(s) if isinstance(s, str) else s for s in record.get(field, ())]
            for field in _INTERNED_FIELDS
        }

    encoded_tests = []
    for t in graph.get("tests", []):
        encoded = {
            "id": t["id"],
            "file": t["file"],
            "name": t["name"],
            "durationMs": t["durationMs"],
            **encode_edges(t),
            "unskippable": t["unskippable"],
        }
        for opt_field in _OPTIONAL_INTERNED_FIELDS:
            if opt_field in t and isinstance(t[opt_field], list):
                encoded[opt_field] = [
                    intern(s) if isinstance(s, str) else s for s in t[opt_field]
                ]
        if "unskippableReason" in t:
            encoded["unskippableReason"] = t["unskippableReason"]
        if t.get("skipped"):
            encoded["skipped"] = True
        if "mutatorEdges" in t:
            encoded["mutatorEdges"] = {**t["mutatorEdges"], **encode_edges(t["mutatorEdges"])}
        encoded_tests.append(encoded)

    out = dict(graph)
    out["stringTable"] = table
    out["tests"] = encoded_tests
    return out


def safe_write_graph_json(graph_path: Path, graph: dict) -> bool:
    """Scrub, intern repeated edge strings, verify zero secret leakage, and write graph_path.

    On a residual leak or benign collision (e.g. POSTGRES_PASSWORD=postgres matching src/postgres.js),
    logs a clear warning naming only the key (never the value), removes graph_path, and returns False
    so the build fails open cleanly without crashing.
    """
    decode_graph_string_table(graph)
    scrub_secret_values_in_graph(graph)
    encoded = encode_graph_string_table(graph)
    payload = json.dumps(encoded, separators=(",", ":")) + "\n"
    leaked_key = find_leaked_secret_in_json(payload)
    if leaked_key is not None:
        sys.stderr.write(
            f"sfci: warning: serialized graph matched secret-like env value ({leaked_key}); "
            "skipping cache save to prevent secret leakage.\n"
        )
        try:
            graph_path.unlink(missing_ok=True)
        except OSError:
            pass
        return False
    graph_path.parent.mkdir(parents=True, exist_ok=True)
    graph_path.write_text(payload, encoding="utf-8")
    return True


def _root_name(node: ast.AST) -> str | None:
    cur = node
    while isinstance(cur, (ast.Attribute, ast.Subscript)):
        cur = cur.value
    if isinstance(cur, ast.Name):
        return cur.id
    return None


def _find_class_qualnames(path: Path) -> set[str]:
    """Return all ClassDef qualnames in a Python file so class-body frames map to <module>."""
    try:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    except (OSError, SyntaxError, UnicodeDecodeError):
        return set()
    classes: set[str] = set()

    def walk_defs(node: ast.AST, prefix: str = "") -> None:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                qual = f"{prefix}.{child.name}" if prefix else child.name
                walk_defs(child, f"{qual}.<locals>")
            elif isinstance(child, ast.ClassDef):
                qual = f"{prefix}.{child.name}" if prefix else child.name
                classes.add(qual)
                walk_defs(child, qual)
            else:
                walk_defs(child, prefix)

    walk_defs(tree)
    return classes


def _find_state_mutator_qualnames(path: Path) -> set[str]:
    """Identify functions in a Python file that mutate module-level, class-level, or self/cls state."""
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
        elif isinstance(stmt, ast.ClassDef):
            module_globals.add(stmt.name)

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

    def fn_mutates_state(fn_node: ast.FunctionDef | ast.AsyncFunctionDef, in_class: bool) -> bool:
        pos_args = fn_node.args.posonlyargs + fn_node.args.args
        receiver = pos_args[0].arg if pos_args and pos_args[0].arg in ("self", "cls") else None
        state_roots = set(module_globals)
        if in_class and receiver is not None:
            state_roots.add(receiver)

        for node in ast.walk(fn_node):
            if node is fn_node:
                continue
            if isinstance(node, ast.Global):
                return True
            if isinstance(node, (ast.Assign, ast.AugAssign)):
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                for t in targets:
                    if isinstance(t, (ast.Subscript, ast.Attribute)):
                        root = _root_name(t.value)
                        if root in state_roots:
                            return True
            if isinstance(node, ast.AnnAssign) and node.value is not None:
                if isinstance(node.target, (ast.Subscript, ast.Attribute)):
                    root = _root_name(node.target.value)
                    if root in state_roots:
                        return True
            if isinstance(node, ast.Delete):
                for t in node.targets:
                    if isinstance(t, (ast.Subscript, ast.Attribute)):
                        root = _root_name(t.value)
                        if root in state_roots:
                            return True
            if isinstance(node, ast.Call):
                if isinstance(node.func, ast.Name) and node.func.id in ("setattr", "delattr"):
                    return True
                if (
                    isinstance(node.func, ast.Attribute)
                    and node.func.attr in mutator_methods
                    and _root_name(node.func.value) in state_roots
                ):
                    return True
        return False

    def walk_defs(node: ast.AST, prefix: str = "", in_class: bool = False) -> None:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                qual = f"{prefix}.{child.name}" if prefix else child.name
                if fn_mutates_state(child, in_class):
                    mutators.add(qual)
                walk_defs(child, f"{qual}.<locals>", in_class=False)
            elif isinstance(child, ast.ClassDef):
                qual = f"{prefix}.{child.name}" if prefix else child.name
                module_globals.add(child.name)
                walk_defs(child, qual, in_class=True)
            else:
                walk_defs(child, prefix, in_class=in_class)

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
                if rel and _is_excluded_rel(rel, git_root):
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
                        if not _is_excluded_rel(rel_found, git_root) and rel_found not in found:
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


def _is_sfci_py_file(filename: str) -> bool:
    """True for any sfci_py adapter module frame (tracer hooks may wrap each other)."""
    if not filename or filename.startswith("<"):
        return False
    try:
        return os.path.dirname(os.path.realpath(filename)) == os.path.dirname(os.path.realpath(__file__))
    except OSError:
        return False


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
        # strace scopes holding the IO of child processes started under this frame
        "scopes": set(),
        "unskippable": False,
        "unskippable_reason": None,
    }


def merge_frame_into(dst: dict[str, Any], src: dict[str, Any]) -> None:
    """Fold one dependency frame into another."""
    for field in ("funcs", "assets", "dirs", "env", "scopes"):
        dst[field].update(src[field])
    if src["unskippable"]:
        dst["unskippable"] = True
        if dst["unskippable_reason"] is None and src.get("unskippable_reason") is not None:
            dst["unskippable_reason"] = src["unskippable_reason"]


# Strace scope keys currently open in this process, innermost last.
_strace_scope_stack: list[str] = []


def _emit_strace_scope(action: str, key: str) -> None:
    if not _STRACE_ACTIVE:
        return
    if action == "push":
        _strace_scope_stack.append(key)
    elif key in _strace_scope_stack:
        _strace_scope_stack.remove(key)
    try:
        os.lstat(f"/__sfci_scope_{action}__/{key}")
    except OSError:
        pass


class PythonTracer:
    """Drop-in per-test dependency recorder for Python 3.12+."""

    def __init__(self, scope_root: Path, git_root: Path | None = None, marker_prefix: str = ""):
        self.scope_root = scope_root.resolve()
        self.repo_root = (git_root or get_git_root(self.scope_root)).resolve()
        self.root_str = str(self.repo_root)
        self._marker_prefix = marker_prefix
        self._active = False
        self._in_collection = False
        self._in_hook = False
        self._tool_id: int | None = None
        self._filename_cache: dict[str, str | None] = {}
        self._mutator_cache: dict[str, set[str]] = {}
        self._class_qualnames_cache: dict[str, set[str]] = {}
        self._module_mutator_edges: dict[str, dict[str, Any]] = {}
        self._module_import_frames: dict[str, dict[str, Any]] = {}
        # conftest.py import frames captured by delta around the import call.
        # Pytest's assertion-rewrite loader execs conftest code directly and
        # never passes through SourceFileLoader.exec_module, so the
        # _module_import_frames mechanism above has no conftest entries.
        self._conftest_import_frames: dict[str, dict[str, Any]] = {}
        self._lru_dep_cache: dict[tuple[int, Any], dict[str, Any]] = {}
        self._cached_prop_dep_cache: dict[tuple[int, int], dict[str, Any]] = {}
        self._dep_frame_stack: list[dict[str, Any]] = []
        self.repo_package_names: set[str] = self._discover_repo_packages()
        self._non_repo_prefixes: tuple[str, ...] = self._build_non_repo_prefixes()
        self._mod_strace_idx = 0
        self._mod_strace_markers: dict[str, str] = {}
        self._conftest_strace_markers: list[str] = []

        self._current_funcs: set[tuple[str, str]] = set()
        self._current_assets: set[str] = set()
        self._current_dirs: set[str] = set()
        self._current_env: set[str] = set()
        self._current_scopes: set[str] = set()
        self._current_unskippable = False
        self._current_unskippable_reason: str | None = None
        # Non-secret runtime env keys observed during recording (names only).
        # build_graph turns them into fail-open globalHashes; they never affect
        # per-test envKeys or the HMAC env check.
        self._runtime_env_keys: set[str] = set()
        self._secret_provenance = SecretEnvProvenance()
        # Sockets bound by this process (normalized) and socket ids proven to
        # talk only to such local endpoints. A loopback/unix peer that was
        # never bound in-process stays unskippable (external daemon).
        self._bound_sock_addrs: set[tuple] = set()
        self._hermetic_socks: weakref.WeakSet = weakref.WeakSet()

        self._orig_hooks: dict[str, Any] = {}
        self._hooks_installed = False

    def _discover_repo_packages(self) -> set[str]:
        """Discover top-level Python package/module names owned by this repo (for site-packages detection)."""
        pkgs: set[str] = set()
        skip = {
            "tests",
            "test",
            "docs",
            "doc",
            "benchmarks",
            "benchmark",
            "scripts",
            "build",
            "dist",
            "node_modules",
            "venv",
            ".venv",
            "__pycache__",
        }
        bases = [self.repo_root, self.repo_root / "src", self.scope_root, self.scope_root / "src"]
        seen_bases: set[Path] = set()
        for base in bases:
            try:
                resolved = base.resolve()
            except OSError:
                continue
            if resolved in seen_bases or not resolved.is_dir():
                continue
            seen_bases.add(resolved)
            is_src_dir = resolved.name == "src"
            try:
                for ent in os.scandir(resolved):
                    if ent.name.startswith(".") or ent.name in skip:
                        continue
                    if ent.is_dir():
                        init_py = Path(ent.path) / "__init__.py"
                        if init_py.is_file():
                            pkgs.add(ent.name)
                        elif is_src_dir and any(Path(ent.path).glob("*.py")):
                            pkgs.add(ent.name)
                    elif is_src_dir and ent.is_file() and ent.name.endswith(".py") and ent.name != "__init__.py":
                        pkgs.add(Path(ent.name).stem)
            except OSError:
                continue
        return pkgs

    def _check_site_packages_shadow(self, path_str: str | None, mod_name: str | None = None) -> bool:
        """If an imported module lives in site-packages/dist-packages but matches a repo package, fail open."""
        if not path_str or not self.repo_package_names:
            return False
        norm = path_str.replace("\\", "/")
        marker = None
        for m in ("/site-packages/", "/dist-packages/"):
            if m in norm:
                marker = m
                break
        if marker is None:
            return False
        cand_names: set[str] = set()
        if mod_name:
            cand_names.add(mod_name.split(".", 1)[0])
        tail = norm.split(marker, 1)[1]
        first = tail.split("/", 1)[0]
        if first.endswith(".py"):
            first = first[:-3]
        if first:
            cand_names.add(first)
        if cand_names & self.repo_package_names:
            self._mark_unskippable()
            return True
        return False

    def get_module_import_frame(self, rel: str) -> dict[str, Any] | None:
        return self._module_import_frames.get(rel)

    def snapshot_current(self) -> dict[str, Any]:
        """Copy the live dependency buckets as a frame."""
        return {
            "funcs": set(self._current_funcs),
            "assets": set(self._current_assets),
            "dirs": set(self._current_dirs),
            "env": set(self._current_env),
            "scopes": set(self._current_scopes),
            "unskippable": self._current_unskippable,
            "unskippable_reason": self._current_unskippable_reason,
        }

    def capture_conftest_import(self, mod: Any, before: dict[str, Any]) -> None:
        """Record import-time activity delta as the conftest frame for mod.

        Called around the import that loaded mod. Only repo conftest.py
        modules are captured; each gets its own frame so one directory's
        conftest taint never leaks into sibling directories.
        """
        mod_file = getattr(mod, "__file__", None)
        if not isinstance(mod_file, str):
            return
        rel = self._rel_code_filename(mod_file)
        if rel is None or Path(rel).name != "conftest.py":
            return
        frame = self._conftest_import_frames.setdefault(rel, _new_dep_frame())
        after = self.snapshot_current()
        for field in ("funcs", "assets", "dirs", "env", "scopes"):
            frame[field].update(after[field] - before[field])
        if after["unskippable"] and not before["unskippable"]:
            frame["unskippable"] = True
            if frame["unskippable_reason"] is None:
                frame["unskippable_reason"] = after.get("unskippable_reason")

    def _get_class_qualnames(self, rel: str) -> set[str]:
        cached = self._class_qualnames_cache.get(rel)
        if cached is not None:
            return cached
        found = _find_class_qualnames(self.repo_root / rel)
        self._class_qualnames_cache[rel] = found
        return found

    def _normalize_py_qualname(self, rel: str, qualname: str) -> str:
        """Map comprehension/lambda qualnames to enclosing named function and class bodies to <module>."""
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

    def _caller_is_repo_code(self) -> bool:
        try:
            f = sys._getframe(2)
        except ValueError:
            return False
        depth = 0
        while f is not None and depth < 14:
            fn = f.f_code.co_filename
            if self._rel_code_filename(fn) is not None:
                return True
            if "_pytest" in fn or "pluggy" in fn or "importlib" in fn or fn.startswith("<frozen "):
                return False
            f = f.f_back
            depth += 1
        return False

    def _is_loader_or_harness_open(self) -> bool:
        try:
            f = sys._getframe(1)
        except ValueError:
            return True
        while f is not None and (
            f.f_code.co_filename == __file__
            and f.f_code.co_name
            in ("_is_loader_or_harness_open", "_on_audit_inner", "_on_audit", "_global_audit_hook")
        ):
            f = f.f_back
        depth = 0
        while f is not None and depth < 14:
            fn = f.f_code.co_filename
            if self._rel_code_filename(fn) is not None:
                return False
            if (
                "importlib" in fn
                or fn.startswith("<frozen ")
                or "_pytest" in fn
                or "pluggy" in fn
                or "sfci_py" in fn
                or fn.endswith(("linecache.py", "traceback.py", "tokenize.py", "inspect.py"))
            ):
                return True
            f = f.f_back
            depth += 1
        return True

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

    def _add_strace_scope(self, key: str) -> None:
        self._current_scopes.add(key)
        for frame in self._dep_frame_stack:
            frame["scopes"].add(key)

    def _record_spawn(self, event: str) -> None:
        """Leave a spawned process to strace when strace can attribute it, else fail open.

        The open strace scope is recorded in the same frames `unskippable` would have reached, so
        a cached fixture, lru_cache hit, or shared singleton that started the process carries the
        child's file and env dependencies to every test that reuses it.
        """
        if not _STRACE_ACTIVE or not _strace_scope_stack:
            self._mark_unskippable()
            return
        if event == "subprocess.Popen":
            # preexec_fn runs repo bytecode in the forked child, where neither sys.monitoring
            # nor strace can see it. C builtins such as os.setsid carry no repo code.
            f = sys._getframe(1)
            while f is not None and f.f_code.co_name != "_execute_child":
                f = f.f_back
            preexec_fn = f.f_locals.get("preexec_fn") if f is not None else None
            if preexec_fn is not None and not isinstance(preexec_fn, types.BuiltinFunctionType):
                self._mark_unskippable()
                return
        self._add_strace_scope(_strace_scope_stack[-1])

    def _mark_socket_unskippable(self, family: Any, addr: Any) -> None:
        """Taint for a peer this process never bound.

        A loopback or unix peer may be a server child of this test. strace sees the bind of
        every traced process and flags the same connect when none of them owns the endpoint.
        """
        if _STRACE_ACTIVE and _strace_scope_stack:
            if family == socket.AF_UNIX:
                return
            host = addr[0] if isinstance(addr, tuple) and addr else None
            if host == "::1" or (isinstance(host, str) and re.fullmatch(r"127(\.\d+){3}", host)):
                return
        self._mark_unskippable()

    def _mark_unskippable(self, reason: str | None = None) -> None:
        if not self._current_unskippable and _DEBUG_TAINT_PATH:
            import traceback

            try:
                with open(_DEBUG_TAINT_PATH, "a", encoding="utf-8") as fh:
                    fh.write("sfci-taint:\n" + "".join(traceback.format_stack(limit=14)))
            except OSError:
                pass
        self._current_unskippable = True
        if reason is not None and self._current_unskippable_reason is None:
            self._current_unskippable_reason = reason
        for frame in self._dep_frame_stack:
            frame["unskippable"] = True
            if reason is not None and frame["unskippable_reason"] is None:
                frame["unskippable_reason"] = reason

    def merge_dep_frame(self, frame: dict[str, Any]) -> None:
        self._current_funcs.update(frame["funcs"])
        self._current_assets.update(frame["assets"])
        self._current_dirs.update(frame["dirs"])
        self._current_env.update(frame["env"])
        self._current_scopes.update(frame["scopes"])
        if frame["unskippable"]:
            self._current_unskippable = True
            if self._current_unskippable_reason is None and frame.get("unskippable_reason") is not None:
                self._current_unskippable_reason = frame["unskippable_reason"]
        for parent in self._dep_frame_stack:
            merge_frame_into(parent, frame)

    def _path_is_in_tempdir(self, raw: str) -> bool:
        try:
            p = Path(raw)
            if not p.is_absolute():
                p = Path.cwd() / p
            norm = Path(os.path.normpath(str(p)))
            for base in {tempfile.gettempdir(), "/tmp"}:
                try:
                    base_p = Path(os.path.normpath(str(Path(base).resolve())))
                except OSError:
                    continue
                if str(norm).startswith(str(base_p) + os.sep):
                    return True
        except (OSError, ValueError):
            return False
        return False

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

    def _rel(self, p: Path, *, resolve_symlinks: bool = True) -> str | None:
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
                if _is_excluded_rel(rel, self.repo_root):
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
                    if not _is_excluded_rel(cand, self.repo_root):
                        rel = cand
            except OSError:
                rel = None
        self._filename_cache[co_filename] = rel
        return rel

    def _direct_caller_is_repo_code(self) -> bool:
        """True when the first non-runner frame above this tracer is repo code.

        Env hooks can be reached as tracer hook -> repo code, or as tracer
        hook -> library/stdlib internal code. A repo module doing
        os.environ.get("X_SECRET") is a real test input; a library reading
        its own credential internally is not, and the socket or subprocess
        it then uses is tracked separately.
        """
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
        """True when a full-env read originates in repo code.

        Walk past runner frames and os.py frames (the _Environ implementation
        itself: keys/items/copy live there, so dict(os.environ) in repo code
        shows an os.py frame between the hook and the repo caller). The first
        remaining frame decides: repo code doing dict(os.environ) is an
        untrackable input, while a library frame iterating the environment
        for its own purposes (urllib proxy lookup, subprocess env copy,
        pytest machinery) is not a test input. Specific keys such code
        reads are still recorded by _record_env_key.
        """
        try:
            f = sys._getframe(1)
        except ValueError:
            return False
        this_file = __file__
        try:
            environ_impl = str((Path(sysconfig.get_path("stdlib")) / "os.py").resolve())
        except Exception:
            environ_impl = ""
        depth = 0
        while f is not None and depth < 40:
            fn = f.f_code.co_filename
            depth += 1
            if fn == this_file or _is_sfci_py_file(fn):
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

    def _record_env_key(self, key: Any, current_value: str | None = None) -> None:
        if not self._active:
            return
        if isinstance(key, bytes):
            key = key.decode("utf-8", "surrogateescape")
        if not isinstance(key, str):
            return
        if key in IGNORED_ENV_KEYS or key.startswith(IGNORED_ENV_PREFIXES):
            return
        if is_secret_env_key(key):
            # Repo reads of a secret env value enforce strict provenance:
            # exempt only when synthesized in a tracked repo file without
            # matching/containing any ambient value; opt-in hmac-tracked-env-keys
            # requires >= 32-byte SFCI_HMAC_KEY; everything else fails open.
            if self._direct_caller_is_repo_code():
                decision = self._secret_provenance.classify_secret_read(key, current_value)
                if decision == "exempt":
                    return
                if decision == "hmac_tracked":
                    self._add_env(key)
                    return
                self._mark_unskippable("secret-env")
            return
        if key.startswith("GITHUB_ARTIFACTS_"):
            return
        if key in RUNTIME_ENV_KEYS or key.startswith(RUNTIME_ENV_PREFIXES):
            self._runtime_env_keys.add(key)
        else:
            self._add_env(key)

    def _on_audit(self, event: str, args: tuple) -> None:
        if self._in_hook:
            return
        self._in_hook = True
        try:
            self._on_audit_inner(event, args)
        finally:
            self._in_hook = False

    def _normalize_sock_addr(self, family: Any, addr: Any) -> tuple | None:
        try:
            if family == socket.AF_UNIX:
                if isinstance(addr, bytes):
                    addr = addr.decode("utf-8", "surrogateescape")
                return (family, str(addr))
            if family == socket.AF_INET:
                return (family, str(addr[0]), int(addr[1]))
            if family == socket.AF_INET6:
                return (family, str(addr[0]).lower(), int(addr[1]))
        except (TypeError, ValueError, IndexError):
            return None
        return None

    def _record_bound_sock(self, sock: Any) -> None:
        try:
            norm = self._normalize_sock_addr(getattr(sock, "family", None), sock.getsockname())
        except OSError:
            return
        if norm is not None:
            self._bound_sock_addrs.add(norm)

    def _sock_addr_is_local_bound(self, family: Any, addr: Any) -> bool:
        norm = self._normalize_sock_addr(family, addr)
        return norm is not None and norm in self._bound_sock_addrs

    def _sock_is_hermetic(self, sock: Any) -> bool:
        """True only for sockets proven to talk to an in-process endpoint.

        Proven means one of: id seen accepting from a locally bound listener,
        one end of socketpair(), a successful connect to an address this
        process bound, or an unnamed AF_UNIX peer (socketpair).
        A loopback peer never bound in this process is an external daemon
        and returns False, so its tests stay unskippable.
        """
        try:
            if sock in self._hermetic_socks:
                return True
        except TypeError:
            pass
        try:
            family = getattr(sock, "family", None)
            peer = sock.getpeername()
        except (OSError, AttributeError):
            return False
        if family == socket.AF_UNIX and peer in ("", b""):
            try:
                self._hermetic_socks.add(sock)
            except TypeError:
                pass
            return True
        if self._sock_addr_is_local_bound(family, peer):
            try:
                self._hermetic_socks.add(sock)
            except TypeError:
                pass
            return True
        return False

    def _on_audit_inner(self, event: str, args: tuple) -> None:
        if event == "open":
            path_arg = args[0] if args else None
            if isinstance(path_arg, (str, bytes, os.PathLike)):
                p_str = path_arg.decode("utf-8", "ignore") if isinstance(path_arg, bytes) else path_arg
                p = Path(p_str)
                rel = self._rel(p, resolve_symlinks=False)
                rel_res = self._rel(p, resolve_symlinks=True)
                for cand in (rel, rel_res):
                    if not cand or cand == ".":
                        continue
                    if cand.endswith(".py"):
                        if not self._is_loader_or_harness_open():
                            self._add_asset(cand)
                    else:
                        self._add_asset(cand)
        elif event in ("os.listdir", "os.scandir"):
            if self._in_collection and not self._caller_is_repo_code():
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
                uri_path = db_str[len("file:") :].split("?", 1)[0] if db_str.startswith("file:") else db_str
                if uri_path not in (":memory:", "") and not uri_path.startswith(":memory:"):
                    named = self._rel(Path(uri_path), resolve_symlinks=False)
                    real = self._rel(Path(uri_path), resolve_symlinks=True)
                    rels = [rel for rel in (named, real) if rel and rel != "."]
                    for rel in rels:
                        self._add_asset(rel)
                    if rels:
                        pass
                    elif self._path_is_in_tempdir(uri_path):
                        # Test-created DB under the system temp dir (tmp_path
                        # style). Its contents are produced during the test
                        # itself, so there is no repo input to track.
                        pass
                    else:
                        self._mark_unskippable()
        elif event == "socket.connect":
            sock_arg = args[0] if args else None
            addr_arg = args[1] if len(args) > 1 else None
            family = getattr(sock_arg, "family", None)
            if sock_arg is not None and self._sock_addr_is_local_bound(family, addr_arg):
                try:
                    self._hermetic_socks.add(sock_arg)
                except TypeError:
                    pass
            elif isinstance(addr_arg, (str, bytes)) and not addr_arg:
                pass
            else:
                self._mark_socket_unskippable(family, addr_arg)
        elif event in (
            "subprocess.Popen",
            "os.system",
            "os.posix_spawn",
        ):
            self._record_spawn(event)
        elif event in ("os.fork", "os.forkpty"):
            # These return into Python bytecode in the child. Repo code that runs there before an
            # execve is seen by neither sys.monitoring nor strace.
            self._mark_unskippable()

    def _on_py_event(self, code, offset):
        if self._active:
            rel = self._rel_code_filename(code.co_filename)
            if rel is not None:
                if rel.endswith(".py"):
                    norm_qual = self._normalize_py_qualname(rel, code.co_qualname)
                    self._add_func((rel, norm_qual))
                elif rel != ".":
                    self._add_asset(rel)
            else:
                self._check_site_packages_shadow(code.co_filename)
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
            merge_frame_into(edges, prior)

    def record_test_mutator_state(self, edges: dict[str, Any]) -> dict[str, Any] | None:
        """Record module-level state mutators executed during a test for downstream tests.

        Returns the `mutates` entry of the test record: the modules whose state the test changed and
        the edges a later test touching them inherits. An incremental record that skips this test
        still needs both.
        """
        mutated_mods: set[str] = set()
        for rel, qual in edges["funcs"]:
            if rel.endswith(".py") and qual in self._get_mutator_qualnames(rel):
                mutated_mods.add(rel)
        for mod in mutated_mods:
            bucket = self._module_mutator_edges.setdefault(mod, _new_dep_frame())
            merge_frame_into(bucket, edges)
        if not mutated_mods:
            return None
        result = {
            "modules": sorted(mutated_mods),
            "functions": sorted(f"{f}::{q}" for f, q in edges["funcs"]),
            "assets": sorted(edges["assets"]),
            "envKeys": sorted(edges["env"]),
            "dirReads": sorted(edges["dirs"]),
            "unskippable": edges["unskippable"],
            # Replaced by the IO of those strace scopes when the trace is merged
            "scopes": sorted(edges["scopes"]),
        }
        if edges.get("unskippable_reason") is not None:
            result["unskippableReason"] = edges["unskippable_reason"]
        return result

    def _record_imported_module(self, mod: Any) -> None:
        if not self._active or mod is None:
            return
        mod_file = getattr(mod, "__file__", None)
        if isinstance(mod_file, str):
            rel = self._rel_code_filename(mod_file)
            if rel is not None and rel.endswith(".py"):
                self._add_func((rel, "<module>"))
                cached = self._module_import_frames.get(rel)
                if cached is not None:
                    self.merge_dep_frame(cached)
            else:
                self._check_site_packages_shadow(mod_file, getattr(mod, "__name__", None))

    def install(self) -> None:
        global _ACTIVE_TRACER
        if self._hooks_installed:
            return
        _ensure_audit_hook_installed()
        _ACTIVE_TRACER = self

        tracer = self
        orig_import = builtins.__import__
        orig_import_module = importlib.import_module
        orig_exec_module = importlib.machinery.SourceFileLoader.exec_module
        orig_getenv = os.getenv
        orig_getenvb = getattr(os, "getenvb", None)
        orig_env_getitem = os.environ.__class__.__getitem__
        orig_env_setitem = os.environ.__class__.__setitem__
        orig_env_delitem = os.environ.__class__.__delitem__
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
        orig_sock_sendto = socket.socket.sendto
        orig_sock_recvfrom = socket.socket.recvfrom
        orig_sock_bind = socket.socket.bind
        orig_sock_listen = socket.socket.listen
        orig_sock_accept = socket.socket.accept
        orig_sock_accept4 = getattr(socket.socket, "accept4", None)
        orig_socketpair = socket.socketpair
        orig_lru_cache = functools.lru_cache
        orig_cache = getattr(functools, "cache", None)
        orig_cached_prop_get = functools.cached_property.__get__

        self._orig_hooks = {
            "import": orig_import,
            "import_module": orig_import_module,
            "exec_module": orig_exec_module,
            "getenv": orig_getenv,
            "getenvb": orig_getenvb,
            "env_getitem": orig_env_getitem,
            "env_setitem": orig_env_setitem,
            "env_delitem": orig_env_delitem,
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
            "sock_sendto": orig_sock_sendto,
            "sock_recvfrom": orig_sock_recvfrom,
            "sock_bind": orig_sock_bind,
            "sock_listen": orig_sock_listen,
            "sock_accept": orig_sock_accept,
            "sock_accept4": orig_sock_accept4,
            "socketpair": orig_socketpair,
            "lru_cache": orig_lru_cache,
            "cache": orig_cache,
            "cached_prop_get": orig_cached_prop_get,
        }

        def hooked_exec_module(loader_self, module):
            __tracebackhide__ = True
            mod_file = getattr(module, "__file__", None) or getattr(loader_self, "path", None)
            if _DEBUG_TAINT_PATH and mod_file and "conftest" in str(mod_file):
                try:
                    with open(_DEBUG_TAINT_PATH, "a", encoding="utf-8") as fh:
                        fh.write(f"exec_module loader={type(loader_self).__name__} file={mod_file}\n")
                except OSError:
                    pass
            rel = tracer._rel_code_filename(mod_file) if isinstance(mod_file, str) else None
            if rel is None or not rel.endswith(".py"):
                if tracer._active and isinstance(mod_file, str):
                    tracer._check_site_packages_shadow(mod_file, getattr(module, "__name__", None))
                return orig_exec_module(loader_self, module)

            frame = tracer.push_dep_frame()
            mkey = f"{tracer._marker_prefix}mod:{tracer._mod_strace_idx}"
            tracer._mod_strace_idx += 1
            tracer._mod_strace_markers[mkey] = rel
            if Path(rel).name == "conftest.py":
                tracer._conftest_strace_markers.append(mkey)
            _emit_strace_scope("push", mkey)
            if tracer._active:
                sys.monitoring.restart_events()
            try:
                return orig_exec_module(loader_self, module)
            finally:
                _emit_strace_scope("pop", mkey)
                tracer.pop_dep_frame()
                existing = tracer._module_import_frames.get(rel)
                if existing is None:
                    tracer._module_import_frames[rel] = frame
                else:
                    merge_frame_into(existing, frame)

        def hooked_import(name, globals=None, locals=None, fromlist=(), level=0):
            __tracebackhide__ = True
            before = tracer.snapshot_current() if tracer._active else None
            mod = orig_import(name, globals, locals, fromlist, level)
            if before is not None and not tracer._in_hook:
                tracer._in_hook = True
                try:
                    tracer.capture_conftest_import(mod, before)
                    if fromlist and hasattr(mod, "__name__"):
                        for item in fromlist:
                            if isinstance(item, str) and item != "*":
                                sub = sys.modules.get(f"{mod.__name__}.{item}")
                                if sub is not None:
                                    tracer.capture_conftest_import(sub, before)
                finally:
                    tracer._in_hook = False
            if tracer._active and not tracer._in_hook:
                tracer._in_hook = True
                try:
                    tracer._record_imported_module(mod)
                    if isinstance(name, str) and name and level == 0:
                        parts = name.split(".")
                        for i in range(1, len(parts) + 1):
                            sub_mod = sys.modules.get(".".join(parts[:i]))
                            if sub_mod is not None and sub_mod is not mod:
                                tracer._record_imported_module(sub_mod)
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
            before = tracer.snapshot_current() if tracer._active else None
            mod = orig_import_module(name, package)
            if before is not None and not tracer._in_hook:
                tracer._in_hook = True
                try:
                    tracer.capture_conftest_import(mod, before)
                finally:
                    tracer._in_hook = False
            if tracer._active and not tracer._in_hook:
                tracer._in_hook = True
                try:
                    tracer._record_imported_module(mod)
                finally:
                    tracer._in_hook = False
            return mod

        def hooked_getenv(key, default=None):
            val = orig_getenv(key, None)
            tracer._record_env_key(key, val)
            return default if val is None else val

        def hooked_getenvb(key, default=None):
            val = orig_getenvb(key, None)
            val_s = val.decode("utf-8", "surrogateescape") if isinstance(val, bytes) else None
            tracer._record_env_key(key, val_s)
            return default if val is None else val

        def hooked_env_getitem(env_self, key):
            try:
                val = orig_env_getitem(env_self, key)
            except KeyError:
                tracer._record_env_key(key, None)
                raise
            val_s = val.decode("utf-8", "surrogateescape") if isinstance(val, bytes) else str(val)
            tracer._record_env_key(key, val_s)
            return val

        def hooked_env_setitem(env_self, key, value):
            key_s = key.decode("utf-8", "surrogateescape") if isinstance(key, bytes) else str(key)
            val_s = value.decode("utf-8", "surrogateescape") if isinstance(value, bytes) else str(value)
            tracer._secret_provenance.record_write(key_s, val_s, tracer._env_write_caller_is_repo_code())
            return orig_env_setitem(env_self, key, value)

        def hooked_env_delitem(env_self, key):
            key_s = key.decode("utf-8", "surrogateescape") if isinstance(key, bytes) else str(key)
            tracer._secret_provenance.record_delete(key_s)
            return orig_env_delitem(env_self, key)

        def hooked_env_get(env_self, key, default=None):
            sentinel = object()
            val = orig_env_get(env_self, key, sentinel)
            if val is sentinel:
                tracer._record_env_key(key, None)
                return default
            val_s = val.decode("utf-8", "surrogateescape") if isinstance(val, bytes) else str(val)
            tracer._record_env_key(key, val_s)
            return val

        def hooked_env_contains(env_self, key):
            present = orig_env_contains(env_self, key)
            val = orig_env_get(env_self, key, None) if present else None
            val_s = (
                val.decode("utf-8", "surrogateescape")
                if isinstance(val, bytes)
                else (str(val) if val is not None else None)
            )
            tracer._record_env_key(key, val_s)
            return present

        def hooked_env_iter(env_self):
            # Full-env iteration by repo code is an untrackable input. The
            # same call inside library, subprocess, or pytest machinery is
            # not a test input; specific keys that code then reads are still
            # recorded by _record_env_key.
            if tracer._active and tracer._full_env_caller_is_repo_code():
                tracer._mark_unskippable()
            return orig_env_iter(env_self)

        def hooked_env_copy(env_self):
            if tracer._active and tracer._full_env_caller_is_repo_code():
                tracer._mark_unskippable()
            return orig_env_copy(env_self)

        def _record_stat_path(path_arg: Any, missing: bool) -> None:
            if not tracer._active or tracer._in_hook or not isinstance(path_arg, (str, bytes, os.PathLike)):
                return
            tracer._in_hook = True
            try:
                if tracer._in_collection and not tracer._caller_is_repo_code():
                    return
                p_str = path_arg.decode("utf-8", "ignore") if isinstance(path_arg, bytes) else path_arg
                if isinstance(p_str, str) and (
                    p_str.startswith("/__sfci_test_") or p_str.startswith("/__sfci_scope_")
                ):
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
            finally:
                tracer._in_hook = False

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

        def _mark_peer_unskippable(sock_self):
            try:
                peer = sock_self.getpeername()
            except OSError:
                peer = None
            tracer._mark_socket_unskippable(getattr(sock_self, "family", None), peer)

        def hooked_sock_send(sock_self, *args, **kwargs):
            if tracer._active and not tracer._sock_is_hermetic(sock_self):
                _mark_peer_unskippable(sock_self)
            return orig_sock_send(sock_self, *args, **kwargs)

        def hooked_sock_sendall(sock_self, *args, **kwargs):
            if tracer._active and not tracer._sock_is_hermetic(sock_self):
                _mark_peer_unskippable(sock_self)
            return orig_sock_sendall(sock_self, *args, **kwargs)

        def hooked_sock_recv(sock_self, *args, **kwargs):
            if tracer._active and not tracer._sock_is_hermetic(sock_self):
                _mark_peer_unskippable(sock_self)
            return orig_sock_recv(sock_self, *args, **kwargs)

        def hooked_sock_recv_into(sock_self, *args, **kwargs):
            if tracer._active and not tracer._sock_is_hermetic(sock_self):
                _mark_peer_unskippable(sock_self)
            return orig_sock_recv_into(sock_self, *args, **kwargs)

        def hooked_sock_sendto(sock_self, *args, **kwargs):
            if tracer._active:
                # sendto(data, address) or sendto(data, flags, address). The address is always
                # checked, because one datagram socket can reach a different endpoint per call.
                addr = args[-1] if len(args) > 1 else None
                family = getattr(sock_self, "family", None)
                if not tracer._sock_addr_is_local_bound(family, addr):
                    tracer._mark_socket_unskippable(family, addr)
            return orig_sock_sendto(sock_self, *args, **kwargs)

        def hooked_sock_recvfrom(sock_self, *args, **kwargs):
            res = orig_sock_recvfrom(sock_self, *args, **kwargs)
            peer = res[1] if isinstance(res, tuple) and len(res) > 1 else None
            if tracer._active and (peer or not tracer._sock_is_hermetic(sock_self)):
                family = getattr(sock_self, "family", None)
                if not tracer._sock_addr_is_local_bound(family, peer):
                    tracer._mark_socket_unskippable(family, peer)
            return res

        def hooked_sock_bind(sock_self, *args, **kwargs):
            res = orig_sock_bind(sock_self, *args, **kwargs)
            tracer._record_bound_sock(sock_self)
            return res

        def hooked_sock_listen(sock_self, *args, **kwargs):
            res = orig_sock_listen(sock_self, *args, **kwargs)
            tracer._record_bound_sock(sock_self)
            return res

        def _mark_accepted_hermetic(listener, conn):
            try:
                if listener in tracer._hermetic_socks:
                    tracer._hermetic_socks.add(conn)
                    return
            except TypeError:
                pass
            try:
                lst_addr = listener.getsockname()
            except (OSError, AttributeError):
                return
            if tracer._sock_addr_is_local_bound(getattr(listener, "family", None), lst_addr):
                try:
                    tracer._hermetic_socks.add(conn)
                except TypeError:
                    pass

        def hooked_sock_accept(sock_self, *args, **kwargs):
            res = orig_sock_accept(sock_self, *args, **kwargs)
            if isinstance(res, tuple) and res and hasattr(res[0], "getsockname"):
                _mark_accepted_hermetic(sock_self, res[0])
            return res

        def hooked_sock_accept4(sock_self, *args, **kwargs):
            res = orig_sock_accept4(sock_self, *args, **kwargs)
            if isinstance(res, tuple) and res and hasattr(res[0], "getsockname"):
                _mark_accepted_hermetic(sock_self, res[0])
            return res

        def hooked_socketpair(*args, **kwargs):
            res = orig_socketpair(*args, **kwargs)
            for s in res:
                try:
                    tracer._hermetic_socks.add(s)
                except TypeError:
                    pass
            return res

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

        def hooked_cached_prop_get(cp_self, instance, owner=None):
            if not tracer._active or instance is None:
                return orig_cached_prop_get(cp_self, instance, owner)
            fn = getattr(cp_self, "func", None)
            code = getattr(fn, "__code__", None)
            if code is not None:
                rel = tracer._rel_code_filename(code.co_filename)
                if rel is not None and rel.endswith(".py"):
                    tracer._add_func((rel, tracer._normalize_py_qualname(rel, code.co_qualname)))
            attrname = getattr(cp_self, "attrname", None)
            inst_dict = getattr(instance, "__dict__", None)
            ckey = (id(cp_self), id(instance))
            if attrname is not None and isinstance(inst_dict, dict) and attrname in inst_dict:
                recorded = tracer._cached_prop_dep_cache.get(ckey)
                if recorded is not None:
                    tracer.merge_dep_frame(recorded)
                return inst_dict[attrname]
            frame = tracer.push_dep_frame()
            sys.monitoring.restart_events()
            try:
                res = orig_cached_prop_get(cp_self, instance, owner)
            finally:
                tracer.pop_dep_frame()
            tracer._cached_prop_dep_cache[ckey] = frame
            return res

        def hooked_cached_prop_set(cp_self, instance, value):
            attrname = getattr(cp_self, "attrname", None)
            if attrname is not None:
                instance.__dict__[attrname] = value
            tracer._cached_prop_dep_cache.pop((id(cp_self), id(instance)), None)

        def hooked_cached_prop_delete(cp_self, instance):
            attrname = getattr(cp_self, "attrname", None)
            if attrname is not None:
                instance.__dict__.pop(attrname, None)
            tracer._cached_prop_dep_cache.pop((id(cp_self), id(instance)), None)

        builtins.__import__ = hooked_import
        importlib.import_module = hooked_import_module
        importlib.machinery.SourceFileLoader.exec_module = hooked_exec_module  # type: ignore[method-assign]
        os.getenv = hooked_getenv
        if orig_getenvb is not None:
            os.getenvb = hooked_getenvb
        # os.environ and os.environb share os._Environ as their class!
        os.environ.__class__.__getitem__ = hooked_env_getitem
        os.environ.__class__.__setitem__ = hooked_env_setitem
        os.environ.__class__.__delitem__ = hooked_env_delitem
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
        socket.socket.sendto = hooked_sock_sendto
        socket.socket.recvfrom = hooked_sock_recvfrom
        socket.socket.bind = hooked_sock_bind
        socket.socket.listen = hooked_sock_listen
        socket.socket.accept = hooked_sock_accept
        if orig_sock_accept4 is not None:
            socket.socket.accept4 = hooked_sock_accept4  # type: ignore[method-assign]
        socket.socketpair = hooked_socketpair  # type: ignore[method-assign]
        functools.lru_cache = hooked_lru_cache
        if orig_cache is not None:
            functools.cache = lambda user_fn: hooked_lru_cache(maxsize=None)(user_fn)
        functools.cached_property.__get__ = hooked_cached_prop_get  # type: ignore[method-assign]
        functools.cached_property.__set__ = hooked_cached_prop_set  # type: ignore[attr-defined]
        functools.cached_property.__delete__ = hooked_cached_prop_delete  # type: ignore[attr-defined]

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
        importlib.machinery.SourceFileLoader.exec_module = h["exec_module"]  # type: ignore[method-assign]
        os.getenv = h["getenv"]
        if h["getenvb"] is not None:
            os.getenvb = h["getenvb"]
        os.environ.__class__.__getitem__ = h["env_getitem"]
        os.environ.__class__.__setitem__ = h["env_setitem"]
        os.environ.__class__.__delitem__ = h["env_delitem"]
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
        socket.socket.sendto = h["sock_sendto"]
        socket.socket.recvfrom = h["sock_recvfrom"]
        socket.socket.bind = h["sock_bind"]
        socket.socket.listen = h["sock_listen"]
        socket.socket.accept = h["sock_accept"]
        if h["sock_accept4"] is not None:
            socket.socket.accept4 = h["sock_accept4"]
        socket.socketpair = h["socketpair"]
        functools.lru_cache = h["lru_cache"]
        if h["cache"] is not None:
            functools.cache = h["cache"]
        functools.cached_property.__get__ = h["cached_prop_get"]  # type: ignore[method-assign]
        if hasattr(functools.cached_property, "__set__"):
            delattr(functools.cached_property, "__set__")
        if hasattr(functools.cached_property, "__delete__"):
            delattr(functools.cached_property, "__delete__")
        self._hooks_installed = False

    def reset_current(self) -> None:
        self._current_funcs = set()
        self._current_assets = set()
        self._current_dirs = set()
        self._current_env = set()
        self._current_scopes = set()
        self._current_unskippable = False
        self._current_unskippable_reason = None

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
        raw_hmac_key = os.environ.get("SFCI_HMAC_KEY") or ""
        hmac_tracked = (
            parse_hmac_tracked_env_keys()
            if len(raw_hmac_key.encode("utf-8")) >= _MIN_HMAC_KEY_BYTES
            else set()
        )
        env_hmac_key = raw_hmac_key or secrets.token_hex(16)
        safe_env_keys = sorted(
            k for k in referenced_env if (not is_secret_env_key(k) or k in hmac_tracked)
        )
        env_snapshot = {k: hmac_env_value(env_hmac_key, os.environ.get(k)) for k in safe_env_keys}
        key_fp = hmac_key_fingerprint(env_hmac_key) if safe_env_keys else ""
        test_file_hashes = {rel: hash_raw_file(self.repo_root / rel) for rel in sorted(referenced_test_files)}
        test_file_bodies: dict[str, dict] = {}
        for rel in sorted(referenced_test_files):
            full = self.repo_root / rel
            if rel.endswith(".py") and full.is_file():
                try:
                    tb = hash_python_test_file(
                        full.read_text(encoding="utf-8"), rel, repo_root=self.repo_root
                    )
                    if tb is not None:
                        test_file_bodies[rel] = tb
                except (OSError, SyntaxError, UnicodeDecodeError):
                    pass

        arch = _normalized_arch()
        pytest_args_norm = os.environ.get("SFCI_INPUT_PYTEST_ARGS", "").strip()
        global_hashes: dict[str, str] = {
            "runtime:python": f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}",
            "runtime:os": sys.platform,
            "runtime:arch": arch,
            "config:pytest": pytest_args_norm,
        }
        # Benign runtime env keys become fail-open globals: a change to any
        # of them reruns everything instead of silently skipping a test that
        # once read it, and a missing SFCI_HMAC_KEY never blocks on them.
        # Only non-secret names classified in _record_env_key reach this set,
        # and only a truncated SHA-256 of the value is stored (never plaintext).
        for rk in sorted(self._runtime_env_keys):
            if is_secret_env_key(rk):
                continue
            global_hashes[f"env:{rk}"] = sha16(os.environ.get(rk) or "<unset>")
        search_dirs = [self.repo_root] if self.repo_root == self.scope_root else [self.repo_root, self.scope_root]
        for base_dir in search_dirs:
            for lock_name in (
                "pyproject.toml",
                "pytest.ini",
                "tox.ini",
                "requirements.txt",
                "uv.lock",
                "poetry.lock",
                "setup.py",
                "setup.cfg",
            ):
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
            "version": 3,
            "language": "python",
            "baseCommit": get_git_head(self.repo_root),
            "hmacKeyFingerprint": key_fp,
            "meta": {
                "scope": scope_rel,
                "os": sys.platform,
                "arch": arch,
                "runtimeVersion": f"python-{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}",
                "adapterVersion": "0.7.0",
            },
            "globalHashes": global_hashes,
            "envSnapshot": env_snapshot,
            "dirHashes": dir_hashes,
            "fileHashes": file_hashes,
            "assetHashes": asset_hashes,
            "testFileHashes": test_file_hashes,
            **({"testFileBodies": test_file_bodies} if test_file_bodies else {}),
            "tests": recorded_tests,
        }
        return scrub_secret_values_in_graph(graph)


_STRACE_USABLE_CACHE: bool | None = None
_STRACE_SECCOMP_CACHE: bool | None = None


def _is_strace_usable(disable_flag: str | None) -> bool:
    global _STRACE_USABLE_CACHE
    if sys.platform != "linux" or disable_flag == "1":
        return False
    if _STRACE_USABLE_CACHE is None:
        import shutil

        _STRACE_USABLE_CACHE = (
            shutil.which("strace") is not None
            and subprocess.run(["strace", "-e", "trace=none", "--", "true"], capture_output=True).returncode == 0
        )
    return _STRACE_USABLE_CACHE


def _is_strace_seccomp_usable() -> bool:
    global _STRACE_SECCOMP_CACHE
    if _STRACE_SECCOMP_CACHE is None:
        _STRACE_SECCOMP_CACHE = (
            subprocess.run(
                ["strace", "-f", "--seccomp-bpf", "-e", "trace=none", "--", "true"],
                capture_output=True,
            ).returncode
            == 0
        )
    return _STRACE_SECCOMP_CACHE


def run_pytest_with_strace(
    scope_root: Path,
    graph_path: Path,
    pytest_args: list[str] | None = None,
    *,
    git_root: Path | None = None,
    python_bin: str | None = None,
    env: dict[str, str] | None = None,
    use_run_server: bool | None = None,
    e2e_mode: str = "auto",
    timeout: float = 120.0,
) -> subprocess.CompletedProcess[str]:
    """
    Run pytest under strace + pytest_sfci and merge strace IO into graph_path.

    When E2E Playwright tracing is active under strace (and `use_run_server` is not False),
    starts `PlaywrightRunServerManager` outside strace so Chromium avoids ptrace overhead,
    passes its single exact `(host, port)` driver address into `strace_tracer`'s
    `exempt_driver_addrs`, and terminates its entire process group on exit.
    """
    import shutil

    from .browser_tracer import PlaywrightRunServerManager
    from .strace_tracer import SYSCALL_SPEC, merge_strace_into_graph

    scope_abs = scope_root.resolve()
    git_abs = (git_root or get_git_root(scope_abs)).resolve()
    py_exe = python_bin or sys.executable
    py_adapter_dir = str(Path(__file__).resolve().parents[1])

    run_env = dict(os.environ if env is None else env)
    cur_pp = run_env.get("PYTHONPATH", "")
    pp_parts = [p for p in cur_pp.split(os.pathsep) if p]
    for needed in (py_adapter_dir, str(scope_abs)):
        if needed not in pp_parts:
            pp_parts.insert(0, needed)
    run_env["PYTHONPATH"] = os.pathsep.join(pp_parts)
    run_env["SFCI_GIT_ROOT"] = str(git_abs)
    run_env["SFCI_SCOPE_ROOT"] = str(scope_abs)
    run_env.setdefault("PYTHONDONTWRITEBYTECODE", "1")

    strace_usable = _is_strace_usable(run_env.get("SFCI_DISABLE_STRACE"))

    with tempfile.TemporaryDirectory(prefix="sfci-runner-") as td:
        td_path = Path(td)
        tmp_graph = td_path / "graph.json"
        trace_log = td_path / "trace.log"
        marker_map = td_path / "markers.json"
        collector_dir = td_path / "e2e-spans"
        collector_dir.mkdir(parents=True, exist_ok=True)

        extra_args = list(pytest_args or ())
        cmd_pytest = [
            py_exe,
            "-m",
            "pytest",
            "-p",
            "sfci_py.pytest_sfci",
            f"--sfci-record={tmp_graph}",
            *([] if e2e_mode == "auto" else [f"--sfci-e2e={e2e_mode}"]),
            *extra_args,
        ]

        mgr: PlaywrightRunServerManager | None = None
        exempt_addrs: set[tuple[str, int]] = set()
        want_run_server = use_run_server
        if want_run_server is None:
            want_run_server = (
                strace_usable
                and e2e_mode != "false"
                and not run_env.get("SFCI_PW_WS_ENDPOINT")
                and (
                    e2e_mode == "true"
                    or importlib.util.find_spec("playwright") is not None
                )
            )

        try:
            if want_run_server and strace_usable:
                pw_bin: list[str] | None = None
                if Path(py_exe).resolve() != Path(sys.executable).resolve():
                    pw_sibling = Path(py_exe).parent / "playwright"
                    if pw_sibling.is_file():
                        pw_bin = [str(pw_sibling)]
                mgr = PlaywrightRunServerManager(playwright_bin=pw_bin)
                mgr.start()
                run_env["SFCI_PW_WS_ENDPOINT"] = mgr.ws_endpoint
                exempt_addrs.add(mgr.driver_addr)

            if strace_usable:
                run_env["SFCI_STRACE_MARKERS"] = "1"
                run_env["SFCI_STRACE_MARKER_MAP"] = str(marker_map)
                run_env.setdefault("SFCI_STRACE_E2E_COLLECTOR_DIR", str(collector_dir))
                strace_cmd = ["strace", "-f"]
                if _is_strace_seccomp_usable():
                    strace_cmd.append("--seccomp-bpf")
                strace_cmd.extend(["-y", "-e", f"trace={SYSCALL_SPEC}", "-s", "256", "-o", str(trace_log), "--"])
                proc = subprocess.run(
                    [*strace_cmd, *cmd_pytest],
                    cwd=scope_abs,
                    env=run_env,
                    capture_output=True,
                    text=True,
                    timeout=timeout,
                )
                if mgr is not None:
                    mgr.stop()
                    mgr = None
                if proc.returncode == 0 and tmp_graph.is_file() and marker_map.is_file():
                    try:
                        merge_strace_into_graph(
                            trace_log,
                            marker_map,
                            tmp_graph,
                            git_abs,
                            scope_abs,
                            trace_collector_dir=collector_dir,
                            exempt_driver_addrs=exempt_addrs or None,
                            env=run_env,
                        )
                    except Exception:
                        tmp_graph.unlink(missing_ok=True)
            else:
                proc = subprocess.run(
                    cmd_pytest,
                    cwd=scope_abs,
                    env=run_env,
                    capture_output=True,
                    text=True,
                    timeout=timeout,
                )

            if proc.returncode == 0 and tmp_graph.is_file():
                graph_path.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(tmp_graph, graph_path)
            return proc
        finally:
            if mgr is not None:
                mgr.stop()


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
        # A conftest may have edited os.environ since startup. Child processes were digested
        # against the environment sfci started with, so hand the CLI that same view.
        hmac_key = _AMBIENT_ENV.get("SFCI_HMAC_KEY")
        if hmac_key:
            env["SFCI_AMBIENT_ENV_DIGEST"] = str(hmac_env_value(hmac_key, ambient_env_material()[0]))
        if env_overrides:
            env.update(env_overrides)
        out = subprocess.check_output(cmd, env=env, text=True)
        return json.loads(out)
