#!/usr/bin/env python3
"""
Linux OS-boundary IO and process tracer using strace.

Captures syscalls that bypass Python-level hooks (C extensions like sqlite3, libpq,
numpy, native libraries, os.system, ProcessPoolExecutor, Path.exists, symlinks):
  - open / openat: non-.py repo files -> assets; O_DIRECTORY -> fd map for getdents
  - stat / lstat / newfstatat / statx: repo paths (including ENOENT) -> assets + parent dirReads
  - readlink / readlinkat: symlink paths -> assets
  - getdents / getdents64: directory listings -> dirReads
  - chdir / fchdir: per-process working directory tracking (supports monkeypatch.chdir)
  - connect / sendto / recvfrom: network/socket IO -> unskippable
  - fork / vfork / clone (non-thread) without a later execve: in-memory forks -> unskippable
  - execve children: every repo file they touch (including .py) -> assets / dirReads, and any
    pre-existing outside input that is not hash-tracked -> unskippable (see child_policy.py)

Supports nested scope attribution via `/__sfci_scope_push__/<key>` and
`/__sfci_scope_pop__/<key>` lstat markers emitted by `pytest_sfci` and `runner`
for tests, fixtures, test files, and imported modules. Scope stacks, working directories, and
fd tables belong to the thread group, so reused pool threads always see the live test scope.
"""
from __future__ import annotations

import hmac
import json
import os
import re
from pathlib import Path
from typing import Any

from .child_policy import ChildPathPolicy, path_and_ancestors
from .path_resolver import PathResolver
from .runner import (
    _DEBUG_TAINT_PATH,
    AMBIENT_ENV_SENTINEL,
    CLI_SCRIPT,
    PythonTracer,
    _is_excluded_rel,
    ambient_env_material,
    decode_graph_string_table,
    hash_dir_listing,
    hash_raw_file,
    hmac_env_value,
    hmac_key_fingerprint,
    safe_write_graph_json,
)

# Keep in sync with STRACE_SYSCALL_SPEC in src/action-entry.ts (asserted by action-entry.test.ts).
# A leading `?` lets strace ignore a syscall the current architecture or kernel headers lack.
SYSCALL_SPEC = (
    "openat,open,stat,lstat,newfstatat,statx,readlink,readlinkat,"
    "getdents,getdents64,chdir,fchdir,connect,sendto,recvfrom,execve,fork,vfork,clone,clone3,"
    "bind,getsockname,accept,accept4,sendmsg,sendmmsg,?access,?faccessat,?faccessat2,?openat2,"
    "?creat,?execveat,?mkdir,?mkdirat,?symlink,?symlinkat,?link,?linkat,"
    "?rename,?renameat,?renameat2,?io_uring_setup"
)

_LINE_RE = re.compile(r"^(?:\[pid\s+(\d+)\]|(\d+))\s+(\w+)\((.*)\)\s+=\s+(.+)$")
_UNFINISHED_RE = re.compile(r"^(?:\[pid\s+(\d+)\]|(\d+))\s+(\w+)\((.*)\s+<unfinished \.\.\.>$")
_RESUMED_RE = re.compile(r"^(?:\[pid\s+(\d+)\]|(\d+))\s+<\.\.\.\s+(\w+)\s+resumed>(.*)\)\s+=\s+(.+)$")
_EXIT_RE = re.compile(r"^(?:\[pid\s+(\d+)\]|(\d+))\s+\+\+\+ (?:exited|killed)\b")
_QUOTED_RE = re.compile(r'"((?:[^"\\]|\\.)*)"')
_ESCAPE_RE = re.compile(r"\\([0-7]{1,3}|.)", re.DOTALL)
_INET_ADDR_RE = re.compile(r'inet_addr\("([^"]+)"\)')
_ISSIX_ADDR_RE = re.compile(r'inet_pton\(AF_INET6,\s*"([^"]+)"(?:,\s*[^)]*)?\)')
_HTONS_RE = re.compile(r"htons\((\d+)\)")
_SUN_PATH_RE = re.compile(r'sun_path="((?:[^"\\]|\\.)*)"')
# One decoded sockaddr struct. Quoted strings are consumed whole so a `}` in a socket path is safe.
_SOCKADDR_RE = re.compile(r'\{sa_family=AF_(?:INET6?|UNIX)\b(?:"(?:[^"\\]|\\.)*"|[^"}])*\}')
_PAYLOAD_RE = re.compile(r'(^\s*\d+(?:<[^>]*>)?,\s*|\biov_base=)"(?:[^"\\]|\\.)*"')
_FD_RE = re.compile(r"^\s*(\d+)")
_FD_PATH_RE = re.compile(r"^\s*(\d+|AT_FDCWD)<([^>]+)>")
_RET_PATH_RE = re.compile(r"^\s*\d+<(/[^>]*)>")
_RET_FD_RE = re.compile(r"^\s*(\d+)")
_SPAWN_SYSCALLS = ("fork", "vfork", "clone", "clone3")
_EXIT_EVENT = "+exit"
_STAT_SYSCALLS = ("stat", "lstat", "newfstatat", "statx")
_OPEN_SYSCALLS = ("open", "openat", "openat2", "creat")
_EXEC_SYSCALLS = ("execve", "execveat")
_DIR_LIST_SYSCALLS = ("getdents", "getdents64")
_MKDIR_SYSCALLS = ("mkdir", "mkdirat")
_SYMLINK_SYSCALLS = ("symlink", "symlinkat")
_RENAME_SYSCALLS = ("rename", "renameat", "renameat2")
_LINK_SYSCALLS = ("link", "linkat")
_TWO_PATH_SYSCALLS = (*_RENAME_SYSCALLS, *_LINK_SYSCALLS)
_DIRFD_SYSCALLS = {
    "openat", "openat2", "newfstatat", "statx", "readlinkat", "faccessat", "faccessat2",
    "mkdirat", "symlinkat", "linkat", "renameat", "renameat2", "execveat",
}  # fmt: skip
# Calls whose first path is an input of an exec'd child. A failed mkdir and the source of a
# rename or hard link reveal outside state just like a read does.
_CHILD_INPUT_SYSCALLS = {
    *_STAT_SYSCALLS, *_OPEN_SYSCALLS, *_EXEC_SYSCALLS, *_MKDIR_SYSCALLS, *_TWO_PATH_SYSCALLS,
    "access", "faccessat", "faccessat2", "readlink", "readlinkat", "chdir",
}  # fmt: skip
_SOCKET_SYSCALLS = {
    "bind", "getsockname", "accept", "accept4", "connect", "sendto", "recvfrom", "sendmsg", "sendmmsg",
}  # fmt: skip
_TEST_SCOPE_RE = re.compile(r"(?:^|:)test:\d+$")
_PUSH_MARKER_PREFIX = "/__sfci_scope_push__/"
_POP_MARKER_PREFIX = "/__sfci_scope_pop__/"


def _unescape(raw: str) -> str:
    """Decode strace C-style escapes (`\\303\\251`, `\\"`) back to a filesystem path."""
    if "\\" not in raw:
        return raw
    simple = {"n": 10, "t": 9, "r": 13, "v": 11, "f": 12}
    out = bytearray()
    pos = 0
    for m in _ESCAPE_RE.finditer(raw):
        out += raw[pos : m.start()].encode("utf-8", "surrogateescape")
        esc = m.group(1)
        if esc[0] in "01234567":
            out.append(int(esc, 8) & 0xFF)
        elif esc in simple:
            out.append(simple[esc])
        else:
            out += esc.encode("utf-8", "surrogateescape")
        pos = m.end()
    out += raw[pos:].encode("utf-8", "surrogateescape")
    return out.decode("utf-8", "surrogateescape")


def _quoted_paths(args_str: str) -> list[str]:
    return [_unescape(q) for q in _QUOTED_RE.findall(args_str)]


def _reassemble_strace_lines(log_text: str) -> list[tuple[str, str, str, str]]:
    """Parse strace lines and reassemble <unfinished ...> / <... resumed> pairs per PID.

    Process exits become `_EXIT_EVENT` rows. A call that never resumed (its process was killed)
    is still emitted with a `?` result so the input it names is not lost.
    """
    pending: dict[tuple[str, str], str] = {}
    parsed: list[tuple[str, str, str, str]] = []
    for raw in log_text.splitlines():
        line = raw.strip()
        if not line:
            continue
        m = _LINE_RE.match(line)
        if m:
            pid = m.group(1) or m.group(2) or "0"
            parsed.append((pid, m.group(3), m.group(4), m.group(5)))
            continue
        mu = _UNFINISHED_RE.match(line)
        if mu:
            pid = mu.group(1) or mu.group(2) or "0"
            pending[(pid, mu.group(3))] = mu.group(4)
            continue
        mr = _RESUMED_RE.match(line)
        if mr:
            pid = mr.group(1) or mr.group(2) or "0"
            syscall = mr.group(3)
            prefix = pending.pop((pid, syscall), "")
            parsed.append((pid, syscall, prefix + mr.group(4), mr.group(5)))
            continue
        me = _EXIT_RE.match(line)
        if me:
            pid = me.group(1) or me.group(2) or "0"
            parsed.append((pid, _EXIT_EVENT, "", ""))
    parsed.extend((pid, syscall, args, "?") for (pid, syscall), args in pending.items())
    return parsed


def _join(base: Path, raw: str) -> str:
    """Absolute form of raw with `..` intact, for PathResolver to interpret."""
    if raw.startswith("/"):
        return raw
    return os.path.join(str(base), raw)


def _rels_in_repo(raw_path: str, repo_root: Path, cwd: Path, resolver: PathResolver) -> list[str]:
    """Repo-relative forms of raw_path: its own name, each symlink it crosses, and its real path."""
    if not raw_path or raw_path.startswith("/proc/") or raw_path.startswith("/sys/"):
        return []
    root_str = str(repo_root)
    rels: list[str] = []
    for path in resolver.spellings(_join(cwd, raw_path)):
        if path == root_str:
            rels.append(".")
        elif path.startswith(root_str + os.sep):
            rel = path[len(root_str) + 1 :]
            if not _is_excluded_rel(rel, root_str):
                rels.append(rel)
    return rels


def _empty_bucket() -> dict:
    return {
        "assets": set(),
        "dirReads": set(),
        "unskippable": False,
        "execs": False,
        "deferredLoopbackConnects": [],
    }


def _is_loopback_addr(addr: tuple | None) -> bool:
    if addr is None:
        return False
    if addr[0] == "inet" and isinstance(addr[1], str) and addr[1].startswith("127."):
        return True
    if addr[0] == "inet6" and addr[1] == "::1":
        return True
    return False


def _normalize_exempt_addrs(exempt_driver_addrs: set[tuple] | None) -> set[tuple]:
    """Normalize exempt driver addresses to ('inet'|'inet6', host, port) tuples."""
    if not exempt_driver_addrs:
        return set()
    out: set[tuple] = set()
    for entry in exempt_driver_addrs:
        if len(entry) == 3:
            out.add((str(entry[0]), str(entry[1]).lower() if entry[0] == "inet6" else str(entry[1]), int(entry[2])))
        elif len(entry) == 2:
            host, port = str(entry[0]), int(entry[1])
            if host == "localhost":
                out.add(("inet", "127.0.0.1", port))
                out.add(("inet6", "::1", port))
            elif ":" in host:
                out.add(("inet6", host.lower(), port))
            else:
                out.add(("inet", host, port))
    return out


def load_verified_server_pids(trace_collector_dir: Path, expected_nonce: str) -> set[str]:
    """Return child PIDs that emitted a verified server_boot NDJSON span matching PID + nonce.

    Files that are truncated (no trailing newline) or contain corrupt JSON lines are rejected
    so incomplete traces never release strace taints.
    """
    if not expected_nonce or not trace_collector_dir.is_dir():
        return set()
    verified: set[str] = set()
    for entry in sorted(trace_collector_dir.iterdir()):
        if not entry.is_file():
            continue
        lower = entry.name.lower()
        if not (lower.endswith(".ndjson") or lower.endswith(".jsonl")):
            continue
        try:
            text = entry.read_text(encoding="utf-8")
        except OSError:
            continue
        if not text or not text.endswith("\n"):
            continue
        file_pids: set[str] = set()
        corrupt = False
        for raw_line in text.splitlines():
            line = raw_line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                corrupt = True
                break
            if not isinstance(obj, dict):
                corrupt = True
                break
            if obj.get("kind") == "server_boot":
                pid_val = obj.get("pid")
                nonce_val = obj.get("nonce")
                if (
                    isinstance(nonce_val, str)
                    and nonce_val
                    and hmac.compare_digest(nonce_val, expected_nonce)
                    and (isinstance(pid_val, int) or (isinstance(pid_val, str) and pid_val.isdigit()))
                    and (not entry.stem.isdigit() or entry.stem == str(pid_val))
                ):
                    file_pids.add(str(pid_val))
        if not corrupt:
            verified.update(file_pids)
    return verified


def load_complete_server_pids(
    trace_collector_dir: Path,
    expected_nonce: str,
    expected_req_ids: set[str] | None = None,
) -> set[str]:
    """Return verified server PIDs that also pass per-request completeness.

    A PID is complete only when:
      1. Its PID-scoped `<pid>.ndjson` file is intact (trailing newline, zero corrupt lines)
         and contains a verified `server_boot` span matching `pid` and `nonce`.
      2. Every `server_request` span in that file has `completed is True` (zero incomplete
         requests) and at least one completed `server_request` was recorded.
      3. If `expected_req_ids` is provided, every expected request ID appears as a completed
         `server_request` span.
    """
    if not expected_nonce or not trace_collector_dir.is_dir():
        return set()
    complete_pids: set[str] = set()
    all_completed_req_ids: set[str] = set()
    for entry in sorted(trace_collector_dir.iterdir()):
        if not entry.is_file():
            continue
        lower = entry.name.lower()
        if not (lower.endswith(".ndjson") or lower.endswith(".jsonl")):
            continue
        try:
            text = entry.read_text(encoding="utf-8")
        except OSError:
            continue
        if not text or not text.endswith("\n"):
            continue
        boot_pid: str | None = None
        req_count = 0
        has_incomplete_req = False
        corrupt = False
        file_req_ids: set[str] = set()
        for raw_line in text.splitlines():
            line = raw_line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                corrupt = True
                break
            if not isinstance(obj, dict):
                corrupt = True
                break
            kind = obj.get("kind")
            if kind == "server_boot":
                pid_val = obj.get("pid")
                nonce_val = obj.get("nonce")
                if (
                    isinstance(nonce_val, str)
                    and nonce_val
                    and hmac.compare_digest(nonce_val, expected_nonce)
                    and (isinstance(pid_val, int) or (isinstance(pid_val, str) and pid_val.isdigit()))
                    and (not entry.stem.isdigit() or entry.stem == str(pid_val))
                ):
                    boot_pid = str(pid_val)
            elif kind == "server_request":
                req_count += 1
                if obj.get("completed") is not True:
                    has_incomplete_req = True
                else:
                    rid = obj.get("reqId")
                    if isinstance(rid, str) and rid:
                        file_req_ids.add(rid)
        if not corrupt and boot_pid is not None and req_count > 0 and not has_incomplete_req:
            complete_pids.add(boot_pid)
            all_completed_req_ids.update(file_req_ids)
    if expected_req_ids is not None and not expected_req_ids.issubset(all_completed_req_ids):
        return set()
    return complete_pids


def _norm_loopback_host(host: str) -> str:
    h = host.strip().lower().strip("[]")
    if h == "localhost":
        return "127.0.0.1"
    return h


def reconcile_loopback_sockets(
    deferred_connects: list[tuple[str, str, int]] | set[tuple[str, str, int]],
    trace_collector_dir: Path | None,
) -> tuple[bool, list[dict[str, Any]]]:
    """Check whether 100% of strace-observed loopback connects are covered by hooked DB drivers.

    Matches per exact `(pid, host, port)` preserving connection multiplicity. An endpoint is
    released ONLY if every strace connect from that PID to `(host, port)` is matched 1-for-1
    by a `hookedDbDriver=True` `socket_event` from that same PID and zero `hookedDbDriver=False`
    spans exist for that `(pid, host, port)` (or globally on that `(host, port)`).
    """
    if not deferred_connects:
        return True, []

    hooked_counts: dict[tuple[str, str, int], int] = {}
    unhooked_endpoints: set[tuple[str, int]] = set()

    if trace_collector_dir is not None and trace_collector_dir.is_dir():
        for entry in sorted(trace_collector_dir.iterdir()):
            if not entry.is_file():
                continue
            lower = entry.name.lower()
            if not (lower.endswith(".ndjson") or lower.endswith(".jsonl")):
                continue
            try:
                text = entry.read_text(encoding="utf-8")
            except OSError:
                return False, [
                    {"kind": "socket_event", "host": h, "port": int(p), "hookedDbDriver": False}
                    for _, h, p in deferred_connects
                ]
            if text and not text.endswith("\n"):
                return False, [
                    {"kind": "socket_event", "host": h, "port": int(p), "hookedDbDriver": False}
                    for _, h, p in deferred_connects
                ]
            file_pid = entry.stem if entry.stem.isdigit() else ""
            for raw_line in text.splitlines():
                line = raw_line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                except json.JSONDecodeError:
                    return False, [
                        {"kind": "socket_event", "host": h, "port": int(p), "hookedDbDriver": False}
                        for _, h, p in deferred_connects
                    ]
                if not isinstance(obj, dict) or obj.get("kind") != "socket_event":
                    continue
                host = _norm_loopback_host(str(obj.get("host", "")))
                port = obj.get("port")
                if not isinstance(port, int):
                    continue
                is_lb = host in ("127.0.0.1", "::1") or host.startswith("127.")
                if not is_lb:
                    continue
                pid_raw = obj.get("pid")
                ev_pid = str(pid_raw) if (isinstance(pid_raw, int) or (isinstance(pid_raw, str) and pid_raw.isdigit())) else file_pid
                if obj.get("hookedDbDriver") is True and ev_pid:
                    key = (ev_pid, host, port)
                    hooked_counts[key] = hooked_counts.get(key, 0) + 1
                else:
                    unhooked_endpoints.add((host, port))

    strace_counts: dict[tuple[str, str, int], int] = {}
    for pid, host, port in deferred_connects:
        key = (str(pid), _norm_loopback_host(host), int(port))
        strace_counts[key] = strace_counts.get(key, 0) + 1

    # Endpoint-wide taint: if ANY caller to (host, port) has an uncovered raw connect
    # or an unhooked socket_event, NEVER release external-socket for ANY caller on (host, port).
    tainted_endpoints: set[tuple[str, int]] = set(unhooked_endpoints)
    for (pid, host, port), count in strace_counts.items():
        if hooked_counts.get((pid, host, port), 0) < count:
            tainted_endpoints.add((host, port))

    unhooked_events: list[dict[str, Any]] = []
    for (pid, host, port), count in sorted(strace_counts.items()):
        if (host, port) in tainted_endpoints:
            emit_count = max(1, count - hooked_counts.get((pid, host, port), 0))
            for _ in range(emit_count):
                unhooked_events.append(
                    {
                        "kind": "socket_event",
                        "pid": int(pid) if pid.isdigit() else pid,
                        "host": host,
                        "port": port,
                        "hookedDbDriver": False,
                    }
                )
    return len(unhooked_events) == 0, unhooked_events


def _parse_sockaddr(args_str: str) -> tuple | None:
    """Normalize a strace sockaddr to (family, address, port-or-path), or None.

    AF_INET port 0 is kept as 0 here; callers needing a concrete bound
    endpoint use getsockname lines, where the kernel reports the real port.
    """
    sun = _SUN_PATH_RE.search(args_str)
    if "AF_UNIX" in args_str and sun:
        return ("unix", sun.group(1))
    port_m = _HTONS_RE.search(args_str)
    port = int(port_m.group(1)) if port_m else 0
    inet6 = _ISSIX_ADDR_RE.search(args_str)
    if inet6:
        return ("inet6", inet6.group(1).lower(), port)
    inet = _INET_ADDR_RE.search(args_str)
    if inet:
        return ("inet", inet.group(1), port)
    return None


def _peer_addrs(args_str: str) -> list[tuple | None]:
    """Every explicit INET or UNIX endpoint a socket call names, or None for one that is unreadable.

    Payload bytes are dropped first, so data that merely looks like a sockaddr is never parsed. A
    netlink dump that mentions AF_INET in its body carries no `sa_family` struct and is ignored.
    """
    return [_parse_sockaddr(m.group(0)) for m in _SOCKADDR_RE.finditer(_PAYLOAD_RE.sub(r'\1""', args_str))]


def _taint(bucket: dict, reason: str) -> None:
    """Mark a scope unskippable, logging why when SFCI_DEBUG_TAINT names a file.

    `reason` must never carry raw syscall arguments, which can hold network payloads or argv.
    """
    if _DEBUG_TAINT_PATH and not bucket["unskippable"]:
        try:
            with open(_DEBUG_TAINT_PATH, "a", encoding="utf-8", errors="replace") as fh:
                fh.write(f"sfci-strace-taint: {reason}\n")
        except OSError:
            pass
    bucket["unskippable"] = True


def _bound_match(addr: tuple, bound_addrs: set) -> tuple | None:
    """Return the endpoint bound in the trace that serves addr, including wildcard listeners."""
    candidates = [addr]
    if addr[0] == "inet" and addr[1].startswith("127."):
        candidates += [("inet", "0.0.0.0", addr[2]), ("inet6", "::", addr[2])]
    elif addr[0] == "inet6" and addr[1] == "::1":
        candidates.append(("inet6", "::", addr[2]))
    return next((c for c in candidates if c in bound_addrs), None)


def _first_fd(args_str: str) -> str | None:
    m = _FD_RE.match(args_str)
    return m.group(1) if m else None


def _resolve_dirfd_cwd(args_str: str, pid: str, pid_cwd: dict[str, Path], base_cwd: Path, fd_to_abs: dict[tuple[str, str], Path]) -> Path:
    m = _FD_PATH_RE.match(args_str)
    if m:
        return Path(_unescape(m.group(2)))
    first = args_str.split(",", 1)[0].strip()
    if first.isdigit() and (pid, first) in fd_to_abs:
        return fd_to_abs[(pid, first)]
    return pid_cwd.get(pid, base_cwd)


def _update_cwd_and_fds(
    pid: str,
    syscall: str,
    args_str: str,
    ret_str: str,
    base_cwd: Path,
    pid_cwd: dict[str, Path],
    fd_to_abs: dict[tuple[str, str], Path],
    resolver: PathResolver,
) -> None:
    cur_cwd = pid_cwd.get(pid, base_cwd)
    if syscall == "chdir" and ret_str.startswith("0"):
        quoted = _quoted_paths(args_str)
        if quoted:
            pid_cwd[pid] = Path(resolver.resolve(_join(cur_cwd, quoted[0]))[0])
    elif syscall == "fchdir" and ret_str.startswith("0"):
        m = _FD_PATH_RE.match(args_str)
        if m:
            pid_cwd[pid] = Path(os.path.normpath(_unescape(m.group(2))))
        else:
            fd = args_str.split(",", 1)[0].strip()
            if (pid, fd) in fd_to_abs:
                pid_cwd[pid] = fd_to_abs[(pid, fd)]
    elif syscall in ("open", "openat") and "O_DIRECTORY" in args_str:
        m_ret = _RET_FD_RE.match(ret_str)
        if m_ret:
            fd = m_ret.group(1)
            m_ret_path = re.search(r"<([^>]+)>", ret_str)
            if m_ret_path:
                fd_to_abs[(pid, fd)] = Path(os.path.normpath(_unescape(m_ret_path.group(1))))
            else:
                quoted = _quoted_paths(args_str)
                if quoted:
                    eff_cwd = (
                        _resolve_dirfd_cwd(args_str, pid, pid_cwd, base_cwd, fd_to_abs)
                        if syscall == "openat"
                        else cur_cwd
                    )
                    fd_to_abs[(pid, fd)] = Path(resolver.resolve(_join(eff_cwd, quoted[0]))[0])


def _is_dualstack_localhost_refused(addr: tuple | None, ret_str: str, bound_addrs: set[tuple]) -> bool:
    """True when `connect` to loopback got ECONNREFUSED/EADDRNOTAVAIL/ENETUNREACH while the
    sibling loopback family (127.0.0.1 <-> ::1) on the exact same port is bound in the traced tree."""
    if addr is None or not ret_str.startswith("-1"):
        return False
    if not any(err in ret_str for err in ("ECONNREFUSED", "ENETUNREACH", "EADDRNOTAVAIL")):
        return False
    fam, host, port = addr[0], addr[1], addr[2] if len(addr) >= 3 else 0
    if not port:
        return False
    if fam == "inet6" and host == "::1":
        return _bound_match(("inet", "127.0.0.1", port), bound_addrs) is not None
    if fam == "inet" and isinstance(host, str) and host.startswith("127."):
        return _bound_match(("inet6", "::1", port), bound_addrs) is not None
    return False


def _apply_syscall_line(
    pid: str,
    syscall: str,
    args_str: str,
    ret_str: str,
    repo_root: Path,
    base_cwd: Path,
    pid_cwd: dict[str, Path],
    fd_to_abs: dict[tuple[str, str], Path],
    bucket: dict,
    sock_state: dict,
    resolver: PathResolver,
) -> None:
    if syscall in ("bind", "getsockname"):
        if not ret_str.startswith("-1"):
            fd = _first_fd(args_str)
            addr = _parse_sockaddr(args_str)
            if fd is not None and addr is not None:
                sock_state["fd_bound"][(pid, fd)] = addr
                if addr[0] == "unix" or addr[2] != 0:
                    sock_state["bound_addrs"].add(addr)
        return

    if syscall in ("accept", "accept4"):
        listener_fd = _first_fd(args_str)
        m_ret = _RET_FD_RE.match(ret_str)
        new_fd = m_ret.group(1) if m_ret else None
        if listener_fd is not None and new_fd is not None and (pid, listener_fd) in sock_state["fd_bound"]:
            sock_state["fd_hermetic"].add((pid, new_fd))
        return

    if syscall == "connect":
        if "AF_INET" in args_str or "AF_INET6" in args_str or "AF_UNIX" in args_str:
            if "/var/run/nscd" in args_str or "/run/systemd/" in args_str:
                return
            fd = _first_fd(args_str)
            addr = _parse_sockaddr(args_str)
            exempt_addrs = sock_state.get("exempt_driver_addrs") or set()
            if (
                fd is not None
                and addr is not None
                and (
                    _bound_match(addr, sock_state["bound_addrs"]) is not None
                    or _bound_match(addr, exempt_addrs) is not None
                )
            ):
                # Endpoint bound inside the traced tree or explicitly exempted
                # as the managed playwright run-server driver socket.
                sock_state["fd_hermetic"].add((pid, fd))
                sock_state["fd_external"].discard((pid, fd))
            elif _is_dualstack_localhost_refused(addr, ret_str, sock_state["bound_addrs"]):
                # Standard dual-stack getaddrinfo("localhost", port) probe: the refused
                # address family never connected, and the sibling loopback family on the
                # exact same port is bound inside the traced tree.
                pass
            elif (
                sock_state.get("defer_loopback_sockets")
                and addr is not None
                and _is_loopback_addr(addr)
            ):
                # Defer loopback DB/service connect taint until mergeDistributedTraces
                # proves 100% of connections to (host, port) came from hooked DB drivers.
                # Append to list (not set) to preserve exact per-PID connection multiplicity.
                bucket["deferredLoopbackConnects"].append((pid, addr[1], addr[2]))
                if fd is not None:
                    sock_state["fd_deferred_loopback"].add((pid, fd))
                    sock_state["fd_external"].discard((pid, fd))
            else:
                _taint(bucket, f"{syscall} peer {addr}")
                if fd is not None:
                    sock_state["fd_external"].add((pid, fd))
                    sock_state["fd_hermetic"].discard((pid, fd))
        return

    if syscall in ("sendto", "recvfrom", "sendmsg", "sendmmsg"):
        fd = _first_fd(args_str)
        peers = _peer_addrs(args_str)
        exempt_addrs = sock_state.get("exempt_driver_addrs") or set()
        external = [
            p
            for p in peers
            if p is None
            or (
                _bound_match(p, sock_state["bound_addrs"]) is None
                and _bound_match(p, exempt_addrs) is None
            )
        ]
        if external:
            # A datagram socket can address any endpoint per call, so an explicit peer is always
            # checked, whatever this fd talked to before.
            _taint(bucket, f"{syscall} peer {external[0]}")
            if fd is not None:
                sock_state["fd_external"].add((pid, fd))
                sock_state["fd_hermetic"].discard((pid, fd))
        elif fd is not None and (pid, fd) in sock_state["fd_external"]:
            if not peers:
                _taint(bucket, f"{syscall} on external fd {fd}")
        elif fd is not None and peers:
            sock_state["fd_hermetic"].add((pid, fd))
        return

    cur_cwd = pid_cwd.get(pid, base_cwd)

    if syscall in ("open", "openat"):
        quoted = _quoted_paths(args_str)
        if not quoted:
            return
        eff_cwd = (
            _resolve_dirfd_cwd(args_str, pid, pid_cwd, base_cwd, fd_to_abs)
            if syscall == "openat"
            else cur_cwd
        )
        for rel in _rels_in_repo(quoted[0], repo_root, eff_cwd, resolver):
            if "O_DIRECTORY" in args_str:
                if rel != ".":
                    bucket["dirReads"].add(rel)
                if (repo_root / rel).is_symlink():
                    bucket["assets"].add(rel)
                continue
            if "ENOENT" in ret_str:
                parent = str(Path(rel).parent)
                if parent != ".":
                    bucket["dirReads"].add(parent)
            if not rel.endswith(".py") and rel != ".":
                bucket["assets"].add(rel)
        return

    if syscall in ("getdents", "getdents64"):
        m = _FD_PATH_RE.match(args_str)
        abs_dir: Path | None = None
        if m:
            abs_dir = Path(_unescape(m.group(2)))
        else:
            fd = args_str.split(",", 1)[0].strip()
            abs_dir = fd_to_abs.get((pid, fd))
        if abs_dir is not None:
            for rel_dir in _rels_in_repo(str(abs_dir), repo_root, cur_cwd, resolver):
                if rel_dir != ".":
                    bucket["dirReads"].add(rel_dir)
        return

    if syscall in ("stat", "lstat", "newfstatat", "statx"):
        quoted = _quoted_paths(args_str)
        if not quoted or not quoted[0]:
            return
        eff_cwd = (
            _resolve_dirfd_cwd(args_str, pid, pid_cwd, base_cwd, fd_to_abs)
            if syscall in ("newfstatat", "statx")
            else cur_cwd
        )
        for rel in _rels_in_repo(quoted[0], repo_root, eff_cwd, resolver):
            if rel == ".":
                continue
            if "ENOENT" in ret_str:
                parent = str(Path(rel).parent)
                if parent != ".":
                    bucket["dirReads"].add(parent)
            full = repo_root / rel
            if not rel.endswith(".py") and ("ENOENT" in ret_str or full.is_symlink() or not full.is_dir()):
                bucket["assets"].add(rel)
        return

    if syscall in ("readlink", "readlinkat"):
        quoted = _quoted_paths(args_str)
        if not quoted:
            return
        eff_cwd = (
            _resolve_dirfd_cwd(args_str, pid, pid_cwd, base_cwd, fd_to_abs)
            if syscall == "readlinkat"
            else cur_cwd
        )
        for rel in _rels_in_repo(quoted[0], repo_root, eff_cwd, resolver):
            if rel != "." and not rel.endswith(".py"):
                bucket["assets"].add(rel)


def _spawned_child_pid(syscall: str, ret_str: str) -> str | None:
    if syscall not in _SPAWN_SYSCALLS:
        return None
    m = _RET_FD_RE.match(ret_str)
    return m.group(1) if m and m.group(1) != "0" else None


def _is_exec_success(syscall: str, ret_str: str) -> bool:
    return syscall in _EXEC_SYSCALLS and ret_str.startswith("0")


_SFCI_CLI_SUBCOMMANDS = frozenset({"hash", "merge-e2e", "resolve-sourcemap", "finalize-e2e"})


def _is_sfci_cli_exec(args_str: str, cli_script_str: str) -> bool:
    """True only for exact `execve(<node>, [..., <CLI_SCRIPT>, <subcommand>, ...], ...)`."""
    bracket_start = args_str.find("[")
    if bracket_start < 0:
        return False
    exe_paths = _quoted_paths(args_str[:bracket_start])
    if not exe_paths or os.path.basename(exe_paths[0]) != "node":
        return False
    bracket_end = args_str.find("]", bracket_start)
    if bracket_end < 0:
        return False
    argv = _quoted_paths(args_str[bracket_start : bracket_end + 1])
    return len(argv) >= 3 and argv[1] == cli_script_str and argv[2] in _SFCI_CLI_SUBCOMMANDS


class _ProcessTree:
    """Process/thread relationships collected from the whole log before any IO is attributed."""

    def __init__(
        self,
        lines: list[tuple[str, str, str, str]],
        expected_cli_pids: set[str] | None = None,
    ):
        self.parent_of: dict[str, tuple[str, bool]] = {}
        self.reused_pids: set[str] = set()
        self._spawn_index: dict[str, int] = {}
        for idx, (pid, syscall, args_str, ret_str) in enumerate(lines):
            child_pid = _spawned_child_pid(syscall, ret_str)
            if child_pid is not None:
                if child_pid in self.parent_of:
                    self.reused_pids.add(child_pid)
                self.parent_of[child_pid] = (pid, "CLONE_THREAD" in args_str)
                self._spawn_index[child_pid] = idx

        self._exec_index: dict[str, int] = {}
        self.pw_driver_pids: set[str] = set()
        cli_script_str = str(CLI_SCRIPT.resolve())
        allowed_cli_pids = expected_cli_pids or set()
        cli_candidate_pids: set[str] = set()
        marker_tgids: set[str] = set()
        all_tgids: dict[str, None] = {}
        for idx, (pid, syscall, args_str, ret_str) in enumerate(lines):
            tgid = self.resolve_tgid(pid)
            all_tgids.setdefault(tgid)
            if _is_exec_success(syscall, ret_str):
                self._exec_index.setdefault(tgid, idx)
                if (
                    "/playwright/driver/node" in args_str
                    and "/playwright/driver/package/cli.js" in args_str
                    and '"run-driver"' in args_str
                ):
                    self.pw_driver_pids.add(tgid)
                elif tgid in allowed_cli_pids and _is_sfci_cli_exec(args_str, cli_script_str):
                    cli_candidate_pids.add(tgid)
            elif syscall in _STAT_SYSCALLS and _PUSH_MARKER_PREFIX in args_str:
                marker_tgids.add(tgid)

        # The harness is the traced root plus every outermost marker emitter (xdist workers). A
        # pytest that a test itself spawns also emits markers but is an ordinary child process.
        self.harness = {t for t in marker_tgids if not marker_tgids.intersection(self._ancestors(t))}
        self.harness.update(list(all_tgids)[:1])
        self.sfci_cli_pids: set[str] = {
            t
            for t in cli_candidate_pids
            if t not in self.reused_pids and self.parent_tgid(t) in self.harness
        }
        self.orphans = {t for t in all_tgids if t not in self.parent_of and t not in self.harness}
        self._exec_traced: dict[str, bool] = {}

    def _ancestors(self, tgid: str) -> list[str]:
        out: list[str] = []
        cur = self.parent_tgid(tgid)
        while cur is not None and cur not in out and cur != tgid:
            out.append(cur)
            cur = self.parent_tgid(cur)
        return out

    def resolve_tgid(self, pid: str) -> str:
        """Walk CLONE_THREAD links up to the thread-group leader."""
        cur = pid
        seen: set[str] = set()
        while cur not in seen:
            seen.add(cur)
            link = self.parent_of.get(cur)
            if link is None or not link[1]:
                return cur
            cur = link[0]
        return cur

    def parent_tgid(self, tgid: str) -> str | None:
        link = self.parent_of.get(tgid)
        return self.resolve_tgid(link[0]) if link is not None else None

    def harness_of(self, tgid: str) -> str | None:
        return next((t for t in (tgid, *self._ancestors(tgid)) if t in self.harness), None)

    def is_exec_traced(self, tgid: str) -> bool:
        """True when all code running in tgid was loaded from disk after a traced execve.

        A process forked from pytest without execve runs bytecode already in memory, which no
        syscall reveals. A process forked by an already exec'd child (a Postgres backend, a
        Chromium renderer, a shell subshell) only holds code its traced ancestor opened.
        """
        cached = self._exec_traced.get(tgid)
        if cached is not None:
            return cached
        parent = self.parent_tgid(tgid)
        if tgid in self.harness:
            result = False
        elif tgid in self._exec_index:
            result = True
        elif parent is None or parent in self.harness:
            result = False
        elif parent in self._exec_index:
            result = self._exec_index[parent] < self._spawn_index[tgid]
        else:
            result = self.is_exec_traced(parent)
        self._exec_traced[tgid] = result
        return result


class _TracedFiles:
    """Filesystem state produced inside the trace, plus input recording for exec'd children."""

    def __init__(self, repo_root: Path, base_cwd: Path, policy: ChildPathPolicy, resolver: PathResolver):
        self._resolver = resolver
        self._root = str(repo_root)
        self._base_cwd = base_cwd
        self._policy = policy
        self._created: set[str] = set()
        self._known_dirs = set(policy.known_dirs)
        # Repo-relative .py paths that pytest's harness just probed for <path>/pyvenv.cfg (ENOTDIR)
        # during collection, so pytest's own collector stat does not pollute observedRepoPaths.
        self._pytest_venv_probed: set[str] = set()

    def _paths(
        self, syscall: str, args_str: str, tgid: str, tgid_cwd: dict[str, Path], fds: dict[tuple[str, str], Path]
    ) -> list[str]:
        """Absolute paths named by a syscall, honoring each `*at` directory fd and keeping `..` intact."""
        out: list[str] = []
        rest = args_str
        for _ in range(2 if syscall in _TWO_PATH_SYSCALLS else 1):
            m = _QUOTED_RE.search(rest)
            if m is None:
                break
            raw = _unescape(m.group(1))
            if raw:
                if raw.startswith("/"):
                    out.append(raw)
                else:
                    base = (
                        _resolve_dirfd_cwd(rest, tgid, tgid_cwd, self._base_cwd, fds)
                        if syscall in _DIRFD_SYSCALLS
                        else tgid_cwd.get(tgid, self._base_cwd)
                    )
                    out.append(_join(base, raw))
            rest = rest[m.end() :].lstrip(", ")
        return out

    def _is_created(self, path: str) -> bool:
        return bool(self._created) and any(p in self._created for p in path_and_ancestors(path))

    def _entry(self, path: str) -> str:
        """Location of the directory entry path names, without following a final symlink."""
        named = self._resolver.spellings(path)[0]
        return os.path.join(self._resolver.resolve(os.path.dirname(named))[0], os.path.basename(named))

    def _mark_created(self, path: str) -> None:
        for p in (self._resolver.spellings(path)[0], self._entry(path)):
            self._created.add(p)
            self._known_dirs.update(path_and_ancestors(p)[1:])

    def track(self, syscall: str, args_str: str, ret_str: str, *ctx: Any) -> None:
        """Remember paths the traced tree itself brought into existence.

        Only calls that prove the path did not hold earlier content count. A plain
        `O_RDWR|O_CREAT` may have opened a pre-existing file, so it does not.
        """
        if ret_str.startswith(("-1", "?")):
            return
        if syscall in _SYMLINK_SYSCALLS:
            target = _quoted_paths(args_str)[:1]
            # symlinkat(target, dirfd, linkpath): only the link path is relative to dirfd
            link_args = _QUOTED_RE.sub("", args_str, count=1).lstrip(", ")
            link = self._paths(syscall, link_args, *ctx)
            if target and link:
                self._mark_created(link[0])
                self._resolver.add_link(self._entry(link[0]), target[0])
            return
        creates = (
            syscall in _MKDIR_SYSCALLS
            or syscall == "creat"
            or (
                syscall in _OPEN_SYSCALLS
                and "O_CREAT" in args_str
                and ("O_EXCL" in args_str or "O_TRUNC" in args_str)
            )
        )
        if creates:
            for path in self._paths(syscall, args_str, *ctx):
                self._mark_created(path)
                if syscall in _OPEN_SYSCALLS:
                    # Truncating through a symlink also replaces the content of its target
                    self._mark_created(self._resolver.resolve(path)[0])
        elif syscall in _RENAME_SYSCALLS or syscall in _LINK_SYSCALLS:
            paths = self._paths(syscall, args_str, *ctx)
            if len(paths) == 2:
                if self._is_created(self._entry(paths[0])):
                    self._mark_created(paths[1])
                self._resolver.move_link(self._entry(paths[0]), self._entry(paths[1]))

    def record_observed_repo_paths(
        self,
        syscall: str,
        args_str: str,
        ret_str: str,
        observed: set[str],
        in_scope_or_child: bool,
        *ctx: Any,
    ) -> bool:
        """Record every repo-relative path (named and symlink-resolved) touched by any syscall.

        Returns True if observedRepoPaths cannot be trusted (io_uring_setup succeeded or any
        process accessed an installed site-packages shadow of a repo package).
        """
        if syscall == "io_uring_setup":
            return not ret_str.startswith("-1")
        if syscall not in _CHILD_INPUT_SYSCALLS:
            return False
        if syscall in _OPEN_SYSCALLS and "O_DIRECTORY" in args_str:
            return False
        missing = (
            "ENOENT" in ret_str
            or "ENOTDIR" in ret_str
            or (syscall in _EXEC_SYSCALLS and ret_str.startswith("-1"))
        )
        paths = self._paths(syscall, args_str, *ctx)
        if syscall in _OPEN_SYSCALLS:
            m_ret = _RET_PATH_RE.match(ret_str)
            if m_ret and not m_ret.group(1).startswith(("/memfd:", "/proc/")):
                paths.append(os.path.normpath(_unescape(m_ret.group(1))))
        for path in dict.fromkeys(paths):
            if path.startswith(("/__sfci_scope_", "/__sfci_test_")):
                continue
            for p in self._resolver.spellings(path):
                if not p.startswith(self._root + os.sep):
                    if not missing and self._policy.shadows_repo_package(p):
                        return True
                    continue
                rel = p[len(self._root) + 1 :]
                if _is_excluded_rel(rel, self._root):
                    continue
                if missing and (
                    rel == "pyvenv.cfg"
                    or rel.endswith("/pyvenv.cfg")
                    or rel == "conda-meta"
                    or rel.endswith("/conda-meta")
                    or rel.endswith("/conda-meta/history")
                ):
                    if not in_scope_or_child and rel.endswith(".py/pyvenv.cfg"):
                        self._pytest_venv_probed.add(rel[: -len("/pyvenv.cfg")])
                    continue
                # Pytest's own collector probes <path>/pyvenv.cfg (ENOTDIR) right before statting
                # sibling .py files in tests/. Only skip unscoped harness stats for those exact
                # collector-probed paths; all hook/plugin/import stats (including warm .pyc) stay recorded.
                if (
                    not in_scope_or_child
                    and syscall in _STAT_SYSCALLS
                    and rel in self._pytest_venv_probed
                ):
                    continue
                observed.add(rel)
        return False

    def record_child(
        self,
        syscall: str,
        args_str: str,
        ret_str: str,
        bucket: dict,
        *ctx: Any,
        exempt_exact_paths: set[str] | None = None,
    ) -> None:
        """Record one filesystem syscall of an exec'd child as an input of its scope."""
        if syscall in _DIR_LIST_SYSCALLS:
            m = _FD_PATH_RE.match(args_str)
            if m:
                self._access(
                    os.path.normpath(_unescape(m.group(2))),
                    bucket,
                    listing=True,
                    exempt_exact_paths=exempt_exact_paths,
                )
            else:
                _taint(bucket, f"{syscall} on unresolved fd")
            return
        if syscall == "io_uring_setup":
            # Reads submitted through a ring never appear as syscalls
            if not ret_str.startswith("-1"):
                _taint(bucket, syscall)
            return
        if syscall in _MKDIR_SYSCALLS and "EEXIST" not in ret_str:
            return
        if syscall not in _CHILD_INPUT_SYSCALLS:
            return
        missing = (
            "ENOENT" in ret_str
            or "ENOTDIR" in ret_str
            or (syscall in _EXEC_SYSCALLS and ret_str.startswith("-1"))
        )
        paths = self._paths(syscall, args_str, *ctx)[:1]
        if not paths:
            # execve from a non-leader thread loses its path in the strace log
            if _is_exec_success(syscall, ret_str):
                _taint(bucket, f"{syscall} without a logged path")
            return
        opened = not ret_str.startswith("-1")
        write_only = (
            opened
            and syscall in _OPEN_SYSCALLS
            and (syscall == "creat" or ("O_WRONLY" in args_str and "O_CREAT" in args_str))
        )
        is_dir_open = syscall in _OPEN_SYSCALLS and "O_DIRECTORY" in args_str
        m_ret = _RET_PATH_RE.match(ret_str) if syscall in _OPEN_SYSCALLS else None
        if m_ret and not m_ret.group(1).startswith(("/memfd:", "/proc/")):
            paths.append(os.path.normpath(_unescape(m_ret.group(1))))
        for path in dict.fromkeys(paths):
            self._access(
                path,
                bucket,
                missing=missing,
                dir_open=is_dir_open,
                write_only=write_only,
                exempt_exact_paths=exempt_exact_paths,
            )

    def _access(
        self,
        path: str,
        bucket: dict,
        *,
        missing: bool = False,
        listing: bool = False,
        dir_open: bool = False,
        write_only: bool = False,
        exempt_exact_paths: set[str] | None = None,
    ) -> None:
        """Record or taint one path, along with every symlink it crosses and the file it reaches."""
        for p in self._resolver.spellings(path):
            if p == self._root:
                if listing:
                    bucket["dirReads"].add(".")
                continue
            in_repo = p.startswith(self._root + os.sep)
            rel = p[len(self._root) + 1 :] if in_repo else ""
            if in_repo and not _is_excluded_rel(rel, self._root):
                if missing and (
                    rel == "pyvenv.cfg"
                    or rel.endswith("/pyvenv.cfg")
                    or rel == "conda-meta"
                    or rel.endswith("/conda-meta")
                ):
                    continue
                if listing or dir_open:
                    bucket["dirReads"].add(rel)
                    if os.path.islink(p):
                        bucket["assets"].add(rel)
                    continue
                if missing and "/" in rel:
                    bucket["dirReads"].add(rel.rsplit("/", 1)[0])
                bucket["assets"].add(rel)
            elif in_repo and {"__pycache__", ".pytest_cache"}.intersection(rel.split("/")):
                continue
            elif not write_only:
                if exempt_exact_paths and not in_repo and p in exempt_exact_paths:
                    continue
                self._access_untracked(p, bucket, in_repo, missing, listing)

    def _access_untracked(self, p: str, bucket: dict, in_repo: bool, missing: bool, listing: bool) -> None:
        if self._is_created(p) or (p in self._known_dirs and not listing):
            return
        if self._policy.shadows_repo_package(p):
            _taint(bucket, f"installed copy of repo package: {p}")
        elif self._policy.is_safe(p):
            return
        elif in_repo and missing:
            bucket["assets"].add(p[len(self._root) + 1 :])
        elif self._policy.is_hash_tracked(p, missing):
            # Absolute, so the digest does not depend on how deep the repo is checked out
            bucket["assets"].add(p)
        else:
            _taint(bucket, f"outside input: {p}")


class _LongLivedChildren:
    """Dependencies that a child left running by one test carries into every later scope.

    A pipe to such a child produces no syscall we trace, so any scope that opens while it runs
    must be assumed to use it. What is carried is the child's own state: all IO from the test
    that started it, plus code it loads later. Data it reads on behalf of a later test belongs
    to that test alone, or one pooled worker would tie every test to every other test's files.

    Only test-started children need this. Tests reach a fixture's or module's child through that
    fixture or module, whose scope pytest_sfci already attributes to them.
    """

    def __init__(self, tree: _ProcessTree, complete_server_pids: set[str] | None = None):
        self._tree = tree
        self._complete_server_pids: set[str] = complete_server_pids or set()
        self._origin: dict[str, list[str]] = {}
        self._running: dict[str, set[str]] = {}
        self._exited: set[str] = set()
        self.buckets: dict[str, dict] = {}

    def _root(self, tgid: str) -> str | None:
        """The process on tgid's ancestry that pytest itself started."""
        cur: str | None = tgid
        for _ in range(len(self._tree.parent_of) + 1):
            if cur is None or cur in self._tree.harness:
                return None
            parent = self._tree.parent_tgid(cur)
            if parent in self._tree.harness:
                return cur
            cur = parent
        return None

    def see(self, tgid: str, scopes: list[str]) -> None:
        """Note a running process. strace may log its syscalls before the line that spawned it."""
        root = self._root(tgid)
        if root is None or tgid in self._exited or not self._tree.is_exec_traced(root):
            return
        if root not in self._origin:
            self._origin[root] = scopes
        if any(_TEST_SCOPE_RE.search(s) for s in self._origin[root]):
            self.buckets.setdefault(self.key(root), _empty_bucket())
            self._running.setdefault(root, set()).add(tgid)

    @staticmethod
    def key(root: str) -> str:
        return f"service:{root}"

    def exit(self, pid: str) -> None:
        self._exited.add(pid)
        for running in self._running.values():
            running.discard(pid)

    def running_keys(self, harness: str) -> set[str]:
        return {self.key(r) for r, live in self._running.items() if live and self._tree.harness_of(r) == harness}

    def record(self, tgid: str, open_scopes: list[str], io: dict) -> None:
        root = self._root(tgid) or ""
        bucket = self.buckets.get(self.key(root))
        if bucket is None:
            return
        # Release served-asset smearing ONLY for the exact PID that emitted a verified
        # complete trace (never inherited by uninstrumented descendants via root).
        # Preserve dirReads, unskippable, execs, and deferredLoopbackConnects on the
        # long-lived child backstop.
        is_complete = tgid in self._complete_server_pids
        if set(self._origin[root]).intersection(open_scopes):
            if is_complete:
                _merge_bucket(bucket, {**io, "assets": set()})
            else:
                _merge_bucket(bucket, io)
        elif not is_complete:
            bucket["assets"].update(a for a in io["assets"] if a.endswith(".py"))


def _merge_bucket(dst: dict, src: dict) -> None:
    dst["assets"] |= src["assets"]
    dst["dirReads"] |= src["dirReads"]
    dst["unskippable"] |= src["unskippable"]
    dst["execs"] |= src["execs"]
    dst["deferredLoopbackConnects"].extend(src["deferredLoopbackConnects"])


def _close_over_links(per_scope: dict[str, dict], links: dict[str, set[str]]) -> dict[str, dict]:
    """Give each scope the IO of every scope or long-lived child it relied on."""
    closed: dict[str, dict] = {}
    for key in per_scope:
        merged = _empty_bucket()
        seen: set[str] = set()
        queue = [key]
        while queue:
            cur = queue.pop()
            if cur in seen or cur not in per_scope:
                continue
            seen.add(cur)
            _merge_bucket(merged, per_scope[cur])
            queue.extend(links.get(cur, ()))
        closed[key] = merged
    return closed


def parse_strace_per_scope(
    log_text: str,
    repo_root: Path,
    cwd: Path | None = None,
    policy: ChildPathPolicy | None = None,
    observed_repo_paths: set[str] | None = None,
    io_uring_flag: list[bool] | None = None,
    verified_server_pids: set[str] | None = None,
    complete_server_pids: set[str] | None = None,
    exempt_driver_addrs: set[tuple] | None = None,
    defer_loopback_sockets: bool = False,
    trace_collector_dir: Path | None = None,
    sfci_cli_pids: set[str] | None = None,
) -> dict[str, dict]:
    """Parse a scope-marker-delimited strace log into per-scope IO summaries.

    Pass 1 builds the process tree, because strace may log a child's syscalls before its parent's
    `<... clone resumed>` line. Pass 2 attributes each syscall to the live scope of its thread group.
    """
    repo_root = repo_root.resolve()
    base_cwd = (cwd or repo_root).resolve()
    per_scope: dict[str, dict] = {}
    tgid_cwd: dict[str, Path] = {}
    fd_to_abs: dict[tuple[str, str], Path] = {}
    tgid_scope_stacks: dict[str, list[str]] = {}
    forked_scopes: dict[str, list[str]] = {}
    seen_before_spawn_line: set[str] = set()
    # scope -> scopes and long-lived children whose IO it also depends on
    links: dict[str, set[str]] = {}

    lines = _reassemble_strace_lines(log_text)
    tree = _ProcessTree(lines, expected_cli_pids=sfci_cli_pids)
    verified_pids: set[str] = verified_server_pids or set()
    complete_pids: set[str] = complete_server_pids or set()
    children = _LongLivedChildren(tree, complete_server_pids=complete_pids)
    resolver = PathResolver()
    files = _TracedFiles(repo_root, base_cwd, policy or ChildPathPolicy(repo_root), resolver)
    collector_dir_spellings: set[str] = (
        set(resolver.spellings(str(trace_collector_dir))) if trace_collector_dir is not None else set()
    )
    verified_exempt_cache: dict[str, set[str]] = {}

    def _verified_self_paths(pid_str: str) -> set[str] | None:
        if trace_collector_dir is None:
            return None
        cached = verified_exempt_cache.get(pid_str)
        if cached is not None:
            return cached
        allowed = set(collector_dir_spellings)
        allowed.update(resolver.spellings(str(trace_collector_dir.parent)))
        for fname in (f"{pid_str}.ndjson", f"{pid_str}.client_requests.ndjson"):
            allowed.update(resolver.spellings(str(trace_collector_dir / fname)))
        verified_exempt_cache[pid_str] = allowed
        return allowed

    # Pre-build bound endpoints from the whole trace before attribution.
    # A server bound by a session fixture, or by a child the test spawned,
    # may log its bind after a client line in a multi-threaded log; a
    # loopback endpoint bound outside the traced tree never appears here.
    sock_state: dict = {
        "bound_addrs": set(),
        "fd_bound": {},
        "fd_hermetic": set(),
        "fd_external": set(),
        "fd_deferred_loopback": set(),
        "exempt_driver_addrs": _normalize_exempt_addrs(exempt_driver_addrs),
        "defer_loopback_sockets": defer_loopback_sockets,
    }
    addr_scopes: dict[tuple, set[str]] = {}
    for pid0, syscall0, args0, ret0 in lines:
        if syscall0 not in ("bind", "getsockname") or ret0.startswith("-1"):
            continue
        fd0 = _first_fd(args0)
        addr0 = _parse_sockaddr(args0)
        if fd0 is None or addr0 is None:
            continue
        sock_state["fd_bound"][(tree.resolve_tgid(pid0), fd0)] = addr0
        if addr0[0] == "unix" or addr0[2] != 0:
            sock_state["bound_addrs"].add(addr0)

    def active_scopes(tgid: str) -> list[str]:
        """Live scope of tgid, or for a forked child its fork-time scope plus the ancestor's live one.

        Including the live ancestor scope covers children seen before their fork line resumes and
        long-lived process pools reused by later tests.
        """
        keys: list[str] = []
        seen: set[str] = set()
        cur: str | None = tgid
        while cur is not None and cur not in seen:
            seen.add(cur)
            stack = tgid_scope_stacks.get(cur)
            if stack:
                keys.append(stack[-1])
                break
            keys.extend(forked_scopes.get(cur, ()))
            cur = tree.parent_tgid(cur)
        return list(dict.fromkeys(keys))

    def open_scopes(tgid: str) -> list[str]:
        return tgid_scope_stacks.get(tree.harness_of(tgid) or "", [])

    def inherited_cwd(tgid: str) -> Path:
        seen: set[str] = set()
        cur: str | None = tgid
        while cur is not None and cur not in seen:
            if cur in tgid_cwd:
                return tgid_cwd[cur]
            seen.add(cur)
            cur = tree.parent_tgid(cur)
        return base_cwd

    for pid, syscall, args_str, ret_str in lines:
        tgid = tree.resolve_tgid(pid)
        if syscall == _EXIT_EVENT:
            children.exit(pid)
            continue
        if tgid not in tgid_cwd:
            tgid_cwd[tgid] = inherited_cwd(tgid)
            seen_before_spawn_line.add(tgid)
        files.track(syscall, args_str, ret_str, tgid, tgid_cwd, fd_to_abs)
        exec_traced = tree.is_exec_traced(tgid)
        scopes = active_scopes(tgid)
        if observed_repo_paths is not None:
            is_exempt_iouring = syscall == "io_uring_setup" and (
                (bool(sock_state["exempt_driver_addrs"]) and tgid in tree.pw_driver_pids)
                or (not scopes and tgid in tree.sfci_cli_pids)
            )
            if not is_exempt_iouring and files.record_observed_repo_paths(
                syscall,
                args_str,
                ret_str,
                observed_repo_paths,
                bool(scopes or exec_traced),
                tgid,
                tgid_cwd,
                fd_to_abs,
            ):
                if io_uring_flag is not None:
                    io_uring_flag[0] = True
        child_io = _empty_bucket()
        if exec_traced:
            children.see(tgid, scopes)
            # Release ONLY for the exact PID that emitted the matching span (never inherited by descendants).
            is_verified_boot = tgid in verified_pids
            is_verified_complete = tgid in complete_pids
            # Before the cwd update, so a relative chdir resolves against the old directory
            if scopes:
                is_exempt_pw_driver_iouring = (
                    syscall == "io_uring_setup"
                    and bool(sock_state["exempt_driver_addrs"])
                    and tgid in tree.pw_driver_pids
                )
                if not is_exempt_pw_driver_iouring:
                    files.record_child(
                        syscall,
                        args_str,
                        ret_str,
                        child_io,
                        tgid,
                        tgid_cwd,
                        fd_to_abs,
                        exempt_exact_paths=_verified_self_paths(tgid) if is_verified_boot else None,
                    )
                if is_verified_complete:
                    # Verified complete server PIDs attribute .py files per-request via
                    # sys.monitoring; keep non-.py repo reads as a backstop.
                    child_io["assets"] = {a for a in child_io["assets"] if not a.endswith(".py")}
            # Release coarse ambient-env exec seal ONLY for the exact verified server PID
            # (or Playwright's own internal run-driver when managed run-server is active).
            is_pw_driver = bool(sock_state["exempt_driver_addrs"]) and tgid in tree.pw_driver_pids
            child_io["execs"] = _is_exec_success(syscall, ret_str) and not is_verified_boot and not is_pw_driver
        _update_cwd_and_fds(tgid, syscall, args_str, ret_str, base_cwd, tgid_cwd, fd_to_abs, resolver)

        child_pid = _spawned_child_pid(syscall, ret_str)
        if child_pid is not None:
            is_process = "CLONE_THREAD" not in args_str
            if child_pid in tree.reused_pids or (is_process and not tree.is_exec_traced(child_pid)):
                for key in scopes:
                    _taint(per_scope[key], f"fork without execve (pid {child_pid})")
            if is_process:
                forked_scopes[child_pid] = scopes
                children.see(child_pid, scopes)
                # Keep a chdir the child already made if its syscalls were logged first
                if child_pid in seen_before_spawn_line:
                    seen_before_spawn_line.discard(child_pid)
                else:
                    tgid_cwd[child_pid] = tgid_cwd[tgid]
            continue

        if _is_exec_success(syscall, ret_str) and not exec_traced:
            for key in scopes:
                _taint(per_scope[key], "pytest process replaced by execve")
            continue

        if syscall in _STAT_SYSCALLS and tgid in tree.harness:
            quoted = _quoted_paths(args_str)
            if quoted:
                raw_p = quoted[0]
                if raw_p.startswith(_PUSH_MARKER_PREFIX):
                    key = raw_p[len(_PUSH_MARKER_PREFIX) :]
                    tgid_scope_stacks.setdefault(tgid, []).append(key)
                    per_scope.setdefault(key, _empty_bucket())
                    links.setdefault(key, set()).update(children.running_keys(tgid))
                    continue
                if raw_p.startswith(_POP_MARKER_PREFIX):
                    key = raw_p[len(_POP_MARKER_PREFIX) :]
                    stack = tgid_scope_stacks.get(tgid)
                    if stack:
                        if stack[-1] == key:
                            stack.pop()
                        elif key in stack:
                            idx = len(stack) - 1 - stack[::-1].index(key)
                            stack.pop(idx)
                    continue

        if syscall in _SOCKET_SYSCALLS:
            # Endpoint state must be tracked even between scopes, or a later test reusing the
            # connection would look like it never left the process.
            sock_io = child_io if exec_traced else _empty_bucket()
            _apply_syscall_line(
                tgid, syscall, args_str, ret_str, repo_root, base_cwd, tgid_cwd, fd_to_abs, sock_io, sock_state,
                resolver,
            )  # fmt: skip
            if not exec_traced:
                if sock_io["unskippable"]:
                    for key in scopes:
                        per_scope[key]["unskippable"] = True
                if sock_io["deferredLoopbackConnects"]:
                    for key in scopes:
                        per_scope[key]["deferredLoopbackConnects"].extend(sock_io["deferredLoopbackConnects"])
            for addr in _peer_addrs(args_str):
                bound = _bound_match(addr, sock_state["bound_addrs"]) if addr is not None else None
                if bound is None:
                    continue
                if syscall in ("bind", "getsockname"):
                    # For a verified complete server, once its bound endpoint has been
                    # attributed to its origin scope (bind or initial port-0 getsockname),
                    # per-request getsockname() calls must not attach later test scopes
                    # to addr_scopes or smear one test's assets into subsequent tests.
                    if syscall == "getsockname" and tgid in complete_pids and bound in addr_scopes:
                        continue
                    addr_scopes.setdefault(bound, set()).update(scopes)
                    continue
                for key in scopes:
                    links.setdefault(key, set()).update(addr_scopes.get(bound, ()))
        elif not exec_traced:
            for key in scopes:
                _apply_syscall_line(
                    tgid,
                    syscall,
                    args_str,
                    ret_str,
                    repo_root,
                    base_cwd,
                    tgid_cwd,
                    fd_to_abs,
                    per_scope[key],
                    sock_state,
                    resolver,
                )

        if exec_traced:
            is_verified_complete = tgid in complete_pids
            is_pw_driver = bool(sock_state["exempt_driver_addrs"]) and tgid in tree.pw_driver_pids
            if is_verified_complete or is_pw_driver:
                # A verified complete server (or Playwright's internal run-driver when
                # browser_tracer owns file uploads/file:// URLs) attributes per-request
                # reads to the active test; never smear back into closed session fixtures.
                live = open_scopes(tgid)
                target_scopes = [live[-1]] if live else scopes
            else:
                target_scopes = scopes
            for key in target_scopes:
                if key in per_scope:
                    _merge_bucket(per_scope[key], child_io)
            if not is_pw_driver:
                record_io = (
                    {**child_io, "assets": set()} if is_verified_complete else child_io
                )
                children.record(tgid, open_scopes(tgid), record_io)

    if tree.orphans:
        # A process whose spawn was never logged cannot be tied to the scope that started it
        for bucket in per_scope.values():
            _taint(bucket, "process with unlogged spawn")

    return {
        k: {
            "assets": sorted(v["assets"]),
            "dirReads": sorted(v["dirReads"]),
            "unskippable": v["unskippable"],
            "execs": v["execs"],
            **(
                {"deferredLoopbackConnects": sorted(v["deferredLoopbackConnects"])}
                if defer_loopback_sockets
                else {}
            ),
        }
        for k, v in _close_over_links({**children.buckets, **per_scope}, links).items()
        if k in per_scope
    }


def _merge_io_into_test(
    test_entry: dict,
    io_data: dict,
    new_assets: set[str],
    new_dirs: set[str],
    e2e_ast_files: set[str] | None = None,
) -> None:
    if io_data["assets"]:
        if e2e_ast_files:
            # Strip AST-tracked JS/TS files from assets ONLY when this specific test
            # has a module/AST edge to that file; preserve direct non-browser reads.
            mod_set = set(test_entry.get("modules") or ())
            filtered = [
                a for a in io_data["assets"] if not (a in e2e_ast_files and a in mod_set)
            ]
        else:
            filtered = list(io_data["assets"])
        if filtered:
            test_entry["assets"] = sorted(set(test_entry["assets"]) | set(filtered))
            new_assets.update(filtered)
    if io_data["dirReads"]:
        test_entry["dirReads"] = sorted(set(test_entry["dirReads"]) | set(io_data["dirReads"]))
        new_dirs.update(io_data["dirReads"])
    if io_data["execs"]:
        test_entry["envKeys"] = sorted(set(test_entry["envKeys"]) | {AMBIENT_ENV_SENTINEL})
    if io_data["unskippable"]:
        test_entry["unskippable"] = True


def _seal_ambient_env(graph: dict, env: dict[str, str] | None = None) -> None:
    """Digest the environment every exec'd child inherited, or fail open when that is impossible.

    A child can read any variable without us seeing it. Non-secret values are covered by one keyed
    HMAC; an ambient secret, or a missing HMAC key, leaves the spawning tests unskippable.
    """
    spawning = [t for t in graph.get("tests", []) if AMBIENT_ENV_SENTINEL in t["envKeys"]]
    if not spawning:
        return
    env_map = os.environ if env is None else env
    hmac_key = env_map.get("SFCI_HMAC_KEY", "")
    material, secret_keys = ambient_env_material(env)
    if not hmac_key or secret_keys:
        for t in spawning:
            for record in (t, t.get("mutatorEdges")):
                if record is not None and AMBIENT_ENV_SENTINEL in record["envKeys"]:
                    record["envKeys"] = [k for k in record["envKeys"] if k != AMBIENT_ENV_SENTINEL]
                    record["unskippable"] = True
        return
    graph["envSnapshot"][AMBIENT_ENV_SENTINEL] = hmac_env_value(hmac_key, material)
    graph["hmacKeyFingerprint"] = hmac_key_fingerprint(hmac_key)


def merge_strace_into_graph(
    log_path: Path,
    marker_map_path: Path,
    graph_path: Path,
    git_root: Path,
    scope_root: Path,
    trace_collector_dir: Path | None = None,
    expected_nonce: str | None = None,
    exempt_driver_addrs: set[tuple] | None = None,
    defer_loopback_sockets: bool = False,
    env: dict[str, str] | None = None,
) -> None:
    """Merge per-test, per-fixture, per-file, and per-module OS-boundary strace IO into graph.json."""
    # Under strace the pytest plugin leaves subprocess taint to this merge, so a missing input
    # must raise and discard the graph instead of leaving it silently incomplete.
    env_map = os.environ if env is None else env
    log_text = log_path.read_text(encoding="utf-8", errors="ignore")
    marker_meta: dict = json.loads(marker_map_path.read_text(encoding="utf-8"))
    policy = ChildPathPolicy(
        git_root.resolve(), PythonTracer(scope_root, git_root=git_root).repo_package_names
    )
    eff_collector_dir = trace_collector_dir
    if eff_collector_dir is None:
        env_cdir = env_map.get("SFCI_TRACE_COLLECTOR_DIR") or marker_meta.get("traceCollectorDir")
        if env_cdir:
            eff_collector_dir = Path(str(env_cdir))
    eff_nonce = expected_nonce if expected_nonce is not None else (
        env_map.get("SFCI_TRACE_NONCE") or str(marker_meta.get("traceNonce") or "")
    )
    eff_exempt_addrs: set[tuple] = set(exempt_driver_addrs or ())
    raw_env_exempt = env_map.get("SFCI_STRACE_EXEMPT_DRIVER_ADDRS")
    if raw_env_exempt:
        try:
            parsed_env_exempt = json.loads(raw_env_exempt)
            if isinstance(parsed_env_exempt, list):
                for pair in parsed_env_exempt:
                    if isinstance(pair, (list, tuple)) and len(pair) == 2:
                        eff_exempt_addrs.add((str(pair[0]), int(pair[1])))
        except (json.JSONDecodeError, ValueError, TypeError):
            pass
    raw_marker_exempt = marker_meta.get("exemptDriverAddrs")
    if isinstance(raw_marker_exempt, list):
        for pair in raw_marker_exempt:
            if isinstance(pair, (list, tuple)) and len(pair) == 2:
                eff_exempt_addrs.add((str(pair[0]), int(pair[1])))
    verified_pids = (
        load_verified_server_pids(eff_collector_dir, eff_nonce)
        if eff_collector_dir is not None and eff_nonce
        else set()
    )
    complete_pids = (
        load_complete_server_pids(eff_collector_dir, eff_nonce)
        if eff_collector_dir is not None and eff_nonce
        else set()
    )
    sfci_cli_pids = {
        str(p) for p in (marker_meta.get("sfciCliPids") or ()) if str(p).isdigit()
    }
    observed_repo_paths: set[str] = set()
    io_uring_flag = [False]
    per_scope = parse_strace_per_scope(
        log_text,
        git_root,
        scope_root,
        policy,
        observed_repo_paths=observed_repo_paths,
        io_uring_flag=io_uring_flag,
        verified_server_pids=verified_pids,
        complete_server_pids=complete_pids,
        exempt_driver_addrs=eff_exempt_addrs or None,
        defer_loopback_sockets=defer_loopback_sockets,
        trace_collector_dir=eff_collector_dir,
        sfci_cli_pids=sfci_cli_pids or None,
    )
    if defer_loopback_sockets:
        all_deferred: list[tuple[str, str, int]] = []
        for io_data in per_scope.values():
            all_deferred.extend(io_data.get("deferredLoopbackConnects") or ())
        if all_deferred:
            all_covered, unhooked_evs = reconcile_loopback_sockets(all_deferred, eff_collector_dir)
            if not all_covered:
                tainted_eps = {(_norm_loopback_host(str(e["host"])), int(e["port"])) for e in unhooked_evs}
                for io_data in per_scope.values():
                    for _, h, p in io_data.get("deferredLoopbackConnects") or ():
                        if (_norm_loopback_host(h), int(p)) in tainted_eps:
                            io_data["unskippable"] = True
                            break
    graph = decode_graph_string_table(json.loads(graph_path.read_text(encoding="utf-8")))

    test_markers: dict[str, str] = marker_meta.get("tests", {})
    file_markers: dict[str, str] = marker_meta.get("files", {})
    mod_markers: dict[str, str] = marker_meta.get("modules", {})
    conftest_markers: list[str] = marker_meta.get("conftestMarkers", [])
    test_fixtures: dict[str, list[str]] = marker_meta.get("testFixtures", {})

    nid_to_io: dict[str, dict] = {}
    for mkey, nid in test_markers.items():
        if mkey in per_scope:
            nid_to_io[nid] = per_scope[mkey]

    file_to_io: dict[str, list[dict]] = {}
    for mkey, rel_file in file_markers.items():
        if mkey in per_scope:
            file_to_io.setdefault(rel_file, []).append(per_scope[mkey])

    mod_to_io: dict[str, list[dict]] = {}
    for mkey, rel_mod in mod_markers.items():
        if mkey in per_scope:
            mod_to_io.setdefault(rel_mod, []).append(per_scope[mkey])

    # A conftest marker only taints tests under that conftest's directory.
    # Markers whose module rel is unknown (older marker maps) fail open to
    # every test, matching the previous behavior for those entries only.
    conftest_rel_by_marker = {
        mkey: rel
        for mkey, rel in mod_markers.items()
        if rel.rsplit("/", 1)[-1] == "conftest.py"
    }
    conftest_ios_global = [
        per_scope[mkey]
        for mkey in conftest_markers
        if mkey in per_scope and mkey not in conftest_rel_by_marker
    ]
    conftest_ios_by_rel = {
        rel: per_scope[mkey]
        for mkey, rel in conftest_rel_by_marker.items()
        if mkey in per_scope
    }

    def _conftest_ios_for(test_file: str) -> list[dict]:
        ios = list(conftest_ios_global)
        for rel, io_data in conftest_ios_by_rel.items():
            cdir = rel.rsplit("/", 1)[0] if "/" in rel else ""
            if cdir == "" or test_file.startswith(cdir + "/"):
                ios.append(io_data)
        return ios

    e2e_ast_files = (
        {
            rel
            for rel in graph.get("fileHashes", {})
            if rel.endswith((".js", ".ts", ".tsx", ".mjs", ".jsx"))
        }
        if graph.get("meta", {}).get("e2eMode")
        else set()
    )
    new_assets: set[str] = set()
    new_dirs: set[str] = set()
    for t in graph.get("tests", []):
        nid = t["id"]
        if nid in nid_to_io:
            _merge_io_into_test(t, nid_to_io[nid], new_assets, new_dirs, e2e_ast_files)
        for io_data in file_to_io.get(t.get("file", ""), ()):
            _merge_io_into_test(t, io_data, new_assets, new_dirs, e2e_ast_files)
        for mod in t.get("modules", ()):
            for io_data in mod_to_io.get(mod, ()):
                _merge_io_into_test(t, io_data, new_assets, new_dirs, e2e_ast_files)
        for io_data in _conftest_ios_for(t.get("file", "")):
            _merge_io_into_test(t, io_data, new_assets, new_dirs, e2e_ast_files)
        for fix_mkey in test_fixtures.get(nid, ()):
            if fix_mkey in per_scope:
                _merge_io_into_test(t, per_scope[fix_mkey], new_assets, new_dirs, e2e_ast_files)
        if "mutatorEdges" in t:
            for mkey in t["mutatorEdges"].pop("scopes"):
                if mkey in per_scope:
                    _merge_io_into_test(t["mutatorEdges"], per_scope[mkey], new_assets, new_dirs, e2e_ast_files)

    _seal_ambient_env(graph, env=env)

    asset_hashes = graph.setdefault("assetHashes", {})
    for rel in sorted(new_assets):
        if rel not in asset_hashes:
            asset_hashes[rel] = hash_raw_file(git_root / rel)

    dir_hashes = graph.setdefault("dirHashes", {})
    for rel in sorted(new_dirs):
        if rel not in dir_hashes:
            dir_hashes[rel] = hash_dir_listing(git_root / rel)

    # Emit the complete, unpruned kernel-observed repo path set only when strace succeeded
    # without io_uring. Without this field, selection stays fail-open on unreferenced files.
    if not io_uring_flag[0]:
        graph["observedRepoPaths"] = sorted(observed_repo_paths)
    else:
        graph.pop("observedRepoPaths", None)

    safe_write_graph_json(graph_path, graph)


if __name__ == "__main__":
    import sys

    if len(sys.argv) == 7 and sys.argv[1] == "--merge":
        merge_strace_into_graph(
            Path(sys.argv[2]),
            Path(sys.argv[3]),
            Path(sys.argv[4]),
            Path(sys.argv[5]),
            Path(sys.argv[6]),
        )
