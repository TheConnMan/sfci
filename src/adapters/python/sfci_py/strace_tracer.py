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
  - execve / fork / vfork / clone (non-thread): subprocesses -> unskippable

Supports nested scope attribution via `/__sfci_scope_push__/<key>` and
`/__sfci_scope_pop__/<key>` lstat markers emitted by `pytest_sfci` and `runner`
for tests, fixtures, test files, and imported modules. Scope stacks, working directories, and
fd tables belong to the thread group, so reused pool threads always see the live test scope.
"""
from __future__ import annotations

import json
import os
import re
from pathlib import Path

SYSCALL_SPEC = (
    "openat,open,stat,lstat,newfstatat,statx,readlink,readlinkat,"
    "getdents,getdents64,chdir,fchdir,connect,sendto,recvfrom,execve,fork,vfork,clone,clone3,"
    "bind,getsockname,accept,accept4"
)

_LINE_RE = re.compile(r"^(?:\[pid\s+(\d+)\]|(\d+))\s+(\w+)\((.*)\)\s+=\s+(.+)$")
_UNFINISHED_RE = re.compile(r"^(?:\[pid\s+(\d+)\]|(\d+))\s+(\w+)\((.*)\s+<unfinished \.\.\.>$")
_RESUMED_RE = re.compile(r"^(?:\[pid\s+(\d+)\]|(\d+))\s+<\.\.\.\s+(\w+)\s+resumed>(.*)\)\s+=\s+(.+)$")
_QUOTED_RE = re.compile(r'"((?:[^"\\]|\\.)*)"')
_INET_ADDR_RE = re.compile(r'inet_addr\("([^"]+)"\)')
_ISSIX_ADDR_RE = re.compile(r'inet_pton\(AF_INET6,\s*"([^"]+)"\)')
_HTONS_RE = re.compile(r"htons\((\d+)\)")
_SUN_PATH_RE = re.compile(r'sun_path="((?:[^"\\]|\\.)*)"')
_FD_RE = re.compile(r"^\s*(\d+)")
_FD_PATH_RE = re.compile(r"^\s*(\d+)<([^>]+)>")
_RET_FD_RE = re.compile(r"^\s*(\d+)")
_SPAWN_SYSCALLS = ("fork", "vfork", "clone", "clone3")
_PUSH_MARKER_PREFIX = "/__sfci_scope_push__/"
_POP_MARKER_PREFIX = "/__sfci_scope_pop__/"


def _reassemble_strace_lines(log_text: str) -> list[tuple[str, str, str, str]]:
    """Parse strace lines and reassemble <unfinished ...> / <... resumed> pairs per PID."""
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
    return parsed


def _rel_if_in_repo(raw_path: str, repo_root: Path, cwd: Path) -> str | None:
    if not raw_path or raw_path.startswith("/proc/") or raw_path.startswith("/sys/"):
        return None
    try:
        p = Path(raw_path)
        if not p.is_absolute():
            p = cwd / p
        norm = Path(os.path.normpath(str(p)))
        root_str = str(repo_root)
        norm_str = str(norm)
        if norm_str == root_str:
            return "."
        if norm_str.startswith(root_str + os.sep):
            rel = norm_str[len(root_str) + 1 :].replace("\\", "/")
            wrapped = f"/{rel}/"
            if (
                "/__pycache__/" in wrapped
                or "/.git/" in wrapped
                or "/.sfci/" in wrapped
                or "/.pytest_cache/" in wrapped
                or "/.venv/" in wrapped
                or "/venv/" in wrapped
                or "/site-packages/" in wrapped
                or "/node_modules/" in wrapped
            ):
                return None
            return rel
    except OSError:
        pass
    return None


def _empty_bucket() -> dict:
    return {"assets": set(), "dirReads": set(), "unskippable": False}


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


def _first_fd(args_str: str) -> str | None:
    m = _FD_RE.match(args_str)
    return m.group(1) if m else None


def _resolve_dirfd_cwd(args_str: str, pid: str, pid_cwd: dict[str, Path], base_cwd: Path, fd_to_abs: dict[tuple[str, str], Path]) -> Path:
    m = _FD_PATH_RE.match(args_str)
    if m:
        return Path(m.group(2))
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
) -> None:
    cur_cwd = pid_cwd.get(pid, base_cwd)
    if syscall == "chdir" and ret_str.startswith("0"):
        quoted = _QUOTED_RE.findall(args_str)
        if quoted:
            p = Path(quoted[0])
            new_cwd = p if p.is_absolute() else (cur_cwd / p)
            pid_cwd[pid] = Path(os.path.normpath(str(new_cwd)))
    elif syscall == "fchdir" and ret_str.startswith("0"):
        m = _FD_PATH_RE.match(args_str)
        if m:
            pid_cwd[pid] = Path(os.path.normpath(m.group(2)))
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
                fd_to_abs[(pid, fd)] = Path(os.path.normpath(m_ret_path.group(1)))
            else:
                quoted = _QUOTED_RE.findall(args_str)
                if quoted:
                    eff_cwd = (
                        _resolve_dirfd_cwd(args_str, pid, pid_cwd, base_cwd, fd_to_abs)
                        if syscall == "openat"
                        else cur_cwd
                    )
                    p = Path(quoted[0])
                    abs_p = p if p.is_absolute() else (eff_cwd / p)
                    fd_to_abs[(pid, fd)] = Path(os.path.normpath(str(abs_p)))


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
    sock_state: dict | None = None,
) -> None:
    if syscall == "execve":
        bucket["unskippable"] = True
        return

    if syscall in ("fork", "vfork"):
        bucket["unskippable"] = True
        return

    if syscall in ("clone", "clone3"):
        if "CLONE_THREAD" not in args_str:
            bucket["unskippable"] = True
        return

    if syscall in ("bind", "getsockname"):
        if sock_state is not None and not ret_str.startswith("-1"):
            fd = _first_fd(args_str)
            addr = _parse_sockaddr(args_str)
            if fd is not None and addr is not None:
                sock_state["fd_bound"][(pid, fd)] = addr
                if addr[0] == "unix" or addr[2] != 0:
                    sock_state["bound_addrs"].add(addr)
        return

    if syscall in ("accept", "accept4"):
        if sock_state is not None:
            listener_fd = _first_fd(args_str)
            m_ret = _RET_FD_RE.match(ret_str)
            new_fd = m_ret.group(1) if m_ret else None
            if (
                listener_fd is not None
                and new_fd is not None
                and (pid, listener_fd) in sock_state["fd_bound"]
            ):
                sock_state["fd_hermetic"].add((pid, new_fd))
        return

    if syscall == "connect":
        if "AF_INET" in args_str or "AF_INET6" in args_str or "AF_UNIX" in args_str:
            if "/var/run/nscd" in args_str or "/run/systemd/" in args_str:
                return
            fd = _first_fd(args_str)
            addr = _parse_sockaddr(args_str)
            if (
                sock_state is not None
                and fd is not None
                and addr is not None
                and addr in sock_state["bound_addrs"]
            ):
                # Endpoint bound inside the traced tree (in-process test
                # server, or a local server child the test spawned). A
                # loopback endpoint never bound in the trace is external.
                sock_state["fd_hermetic"].add((pid, fd))
                sock_state["fd_external"].discard((pid, fd))
            else:
                bucket["unskippable"] = True
                if sock_state is not None and fd is not None:
                    sock_state["fd_external"].add((pid, fd))
                    sock_state["fd_hermetic"].discard((pid, fd))
        return

    if syscall in ("sendto", "recvfrom"):
        if sock_state is not None:
            fd = _first_fd(args_str)
            if fd is not None and (pid, fd) in sock_state["fd_hermetic"]:
                return
            if fd is not None and (pid, fd) in sock_state["fd_external"]:
                bucket["unskippable"] = True
                return
        if "AF_INET" in args_str or "AF_INET6" in args_str or "AF_UNIX" in args_str:
            addr = _parse_sockaddr(args_str)
            if sock_state is not None and addr is not None and addr in sock_state["bound_addrs"]:
                fd = _first_fd(args_str)
                if fd is not None:
                    sock_state["fd_hermetic"].add((pid, fd))
                return
            bucket["unskippable"] = True
        return

    cur_cwd = pid_cwd.get(pid, base_cwd)

    if syscall in ("open", "openat"):
        quoted = _QUOTED_RE.findall(args_str)
        if not quoted:
            return
        eff_cwd = (
            _resolve_dirfd_cwd(args_str, pid, pid_cwd, base_cwd, fd_to_abs)
            if syscall == "openat"
            else cur_cwd
        )
        rel = _rel_if_in_repo(quoted[0], repo_root, eff_cwd)
        if rel is None:
            return
        if "O_DIRECTORY" in args_str:
            if rel != ".":
                bucket["dirReads"].add(rel)
        elif "ENOENT" in ret_str:
            parent = str(Path(rel).parent).replace("\\", "/")
            if parent != ".":
                bucket["dirReads"].add(parent)
            if not rel.endswith(".py"):
                bucket["assets"].add(rel)
        else:
            if not rel.endswith(".py") and rel != ".":
                bucket["assets"].add(rel)
        return

    if syscall in ("getdents", "getdents64"):
        m = _FD_PATH_RE.match(args_str)
        abs_dir: Path | None = None
        if m:
            abs_dir = Path(m.group(2))
        else:
            fd = args_str.split(",", 1)[0].strip()
            abs_dir = fd_to_abs.get((pid, fd))
        if abs_dir is not None:
            rel_dir = _rel_if_in_repo(str(abs_dir), repo_root, cur_cwd)
            if rel_dir is not None and rel_dir != ".":
                bucket["dirReads"].add(rel_dir)
        return

    if syscall in ("stat", "lstat", "newfstatat", "statx"):
        quoted = _QUOTED_RE.findall(args_str)
        if not quoted or not quoted[0]:
            return
        eff_cwd = (
            _resolve_dirfd_cwd(args_str, pid, pid_cwd, base_cwd, fd_to_abs)
            if syscall in ("newfstatat", "statx")
            else cur_cwd
        )
        rel = _rel_if_in_repo(quoted[0], repo_root, eff_cwd)
        if rel is None or rel == ".":
            return
        if "ENOENT" in ret_str:
            parent = str(Path(rel).parent).replace("\\", "/")
            if parent != ".":
                bucket["dirReads"].add(parent)
            if not rel.endswith(".py"):
                bucket["assets"].add(rel)
        elif not rel.endswith(".py"):
            full = repo_root / rel
            if not full.is_dir():
                bucket["assets"].add(rel)
        return

    if syscall in ("readlink", "readlinkat"):
        quoted = _QUOTED_RE.findall(args_str)
        if not quoted:
            return
        eff_cwd = (
            _resolve_dirfd_cwd(args_str, pid, pid_cwd, base_cwd, fd_to_abs)
            if syscall == "readlinkat"
            else cur_cwd
        )
        rel = _rel_if_in_repo(quoted[0], repo_root, eff_cwd)
        if rel and rel != "." and not rel.endswith(".py"):
            bucket["assets"].add(rel)


def _spawned_child_pid(syscall: str, ret_str: str) -> str | None:
    if syscall not in _SPAWN_SYSCALLS:
        return None
    m = _RET_FD_RE.match(ret_str)
    return m.group(1) if m and m.group(1) != "0" else None


class _ProcessTree:
    """Process/thread relationships collected from the whole log before any IO is attributed."""

    def __init__(self, lines: list[tuple[str, str, str, str]]):
        self.parent_of: dict[str, tuple[str, bool]] = {}
        for pid, syscall, args_str, ret_str in lines:
            child_pid = _spawned_child_pid(syscall, ret_str)
            if child_pid is not None:
                self.parent_of[child_pid] = (pid, "CLONE_THREAD" in args_str)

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


def parse_strace_per_scope(log_text: str, repo_root: Path, cwd: Path | None = None) -> dict[str, dict]:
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

    lines = _reassemble_strace_lines(log_text)
    tree = _ProcessTree(lines)

    # Pre-build bound endpoints from the whole trace before attribution.
    # A server bound by a session fixture, or by a child the test spawned,
    # may log its bind after a client line in a multi-threaded log; a
    # loopback endpoint bound outside the traced tree never appears here.
    sock_state: dict = {"bound_addrs": set(), "fd_bound": {}, "fd_hermetic": set(), "fd_external": set()}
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
        if tgid not in tgid_cwd:
            tgid_cwd[tgid] = inherited_cwd(tgid)
            seen_before_spawn_line.add(tgid)
        _update_cwd_and_fds(tgid, syscall, args_str, ret_str, base_cwd, tgid_cwd, fd_to_abs)

        child_pid = _spawned_child_pid(syscall, ret_str)
        if child_pid is not None and "CLONE_THREAD" not in args_str:
            forked_scopes[child_pid] = active_scopes(tgid)
            # Keep a chdir the child already made if its syscalls were logged first
            if child_pid in seen_before_spawn_line:
                seen_before_spawn_line.discard(child_pid)
            else:
                tgid_cwd[child_pid] = tgid_cwd[tgid]

        if syscall in ("stat", "lstat", "newfstatat", "statx"):
            quoted = _QUOTED_RE.findall(args_str)
            if quoted:
                raw_p = quoted[0]
                if raw_p.startswith(_PUSH_MARKER_PREFIX):
                    key = raw_p[len(_PUSH_MARKER_PREFIX) :]
                    tgid_scope_stacks.setdefault(tgid, []).append(key)
                    per_scope.setdefault(key, _empty_bucket())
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

        for active_key in active_scopes(tgid):
            _apply_syscall_line(
                tgid,
                syscall,
                args_str,
                ret_str,
                repo_root,
                base_cwd,
                tgid_cwd,
                fd_to_abs,
                per_scope[active_key],
                sock_state,
            )

    return {
        k: {
            "assets": sorted(v["assets"]),
            "dirReads": sorted(v["dirReads"]),
            "unskippable": v["unskippable"],
        }
        for k, v in per_scope.items()
    }


def _merge_io_into_test(test_entry: dict, io_data: dict, new_assets: set[str], new_dirs: set[str]) -> None:
    if io_data["assets"]:
        test_entry["assets"] = sorted(set(test_entry["assets"]) | set(io_data["assets"]))
        new_assets.update(io_data["assets"])
    if io_data["dirReads"]:
        test_entry["dirReads"] = sorted(set(test_entry["dirReads"]) | set(io_data["dirReads"]))
        new_dirs.update(io_data["dirReads"])
    if io_data["unskippable"]:
        test_entry["unskippable"] = True


def merge_strace_into_graph(
    log_path: Path,
    marker_map_path: Path,
    graph_path: Path,
    git_root: Path,
    scope_root: Path,
) -> None:
    """Merge per-test, per-fixture, per-file, and per-module OS-boundary strace IO into graph.json."""
    from .runner import (
        decode_graph_string_table,
        hash_dir_listing,
        hash_raw_file,
        safe_write_graph_json,
    )

    if not log_path.exists() or not marker_map_path.exists() or not graph_path.exists():
        return
    log_text = log_path.read_text(encoding="utf-8", errors="ignore")
    marker_meta: dict = json.loads(marker_map_path.read_text(encoding="utf-8"))
    per_scope = parse_strace_per_scope(log_text, git_root, scope_root)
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

    new_assets: set[str] = set()
    new_dirs: set[str] = set()
    for t in graph.get("tests", []):
        nid = t["id"]
        if nid in nid_to_io:
            _merge_io_into_test(t, nid_to_io[nid], new_assets, new_dirs)
        for io_data in file_to_io.get(t.get("file", ""), ()):
            _merge_io_into_test(t, io_data, new_assets, new_dirs)
        for mod in t.get("modules", ()):
            for io_data in mod_to_io.get(mod, ()):
                _merge_io_into_test(t, io_data, new_assets, new_dirs)
        for io_data in _conftest_ios_for(t.get("file", "")):
            _merge_io_into_test(t, io_data, new_assets, new_dirs)
        for fix_mkey in test_fixtures.get(nid, ()):
            if fix_mkey in per_scope:
                _merge_io_into_test(t, per_scope[fix_mkey], new_assets, new_dirs)

    asset_hashes = graph.setdefault("assetHashes", {})
    for rel in sorted(new_assets):
        if rel not in asset_hashes:
            asset_hashes[rel] = hash_raw_file(git_root / rel)

    dir_hashes = graph.setdefault("dirHashes", {})
    for rel in sorted(new_dirs):
        if rel not in dir_hashes:
            dir_hashes[rel] = hash_dir_listing(git_root / rel)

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
