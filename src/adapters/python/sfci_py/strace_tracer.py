#!/usr/bin/env python3
"""
Linux OS-boundary IO and process tracer using strace.

Captures syscalls that bypass Python-level hooks (C extensions like sqlite3, libpq,
numpy, native libraries, os.system, ProcessPoolExecutor, Path.exists, symlinks):
  - open / openat: non-.py repo files -> assets; O_DIRECTORY -> fd map for getdents
  - stat / lstat / newfstatat / statx: repo paths (including ENOENT) -> assets + parent dirReads
  - readlink / readlinkat: symlink paths -> assets
  - getdents / getdents64: directory listings -> dirReads
  - connect / sendto / recvfrom: network/socket IO -> unskippable
  - execve / fork / vfork / clone (non-thread): subprocesses -> unskippable

Also supports per-test attribution via `/__sfci_test_start__/<idx>` and `/__sfci_test_end__/<idx>`
lstat markers emitted by `pytest_sfci` during record mode.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

SYSCALL_SPEC = (
    "openat,open,stat,lstat,newfstatat,statx,readlink,readlinkat,"
    "getdents,getdents64,connect,sendto,recvfrom,execve,fork,vfork,clone,clone3"
)

_LINE_RE = re.compile(r"^(?:\[pid\s+(\d+)\]|(\d+))\s+(\w+)\((.*)\)\s+=\s+(.+)$")
_UNFINISHED_RE = re.compile(r"^(?:\[pid\s+(\d+)\]|(\d+))\s+(\w+)\((.*)\s+<unfinished \.\.\.>$")
_RESUMED_RE = re.compile(r"^(?:\[pid\s+(\d+)\]|(\d+))\s+<\.\.\.\s+(\w+)\s+resumed>(.*)\)\s+=\s+(.+)$")
_QUOTED_RE = re.compile(r'"((?:[^"\\]|\\.)*)"')
_START_MARKER_PREFIX = "/__sfci_test_start__/"
_END_MARKER_PREFIX = "/__sfci_test_end__/"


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


def strace_available() -> bool:
    strace_bin = shutil.which("strace")
    if not strace_bin:
        return False
    try:
        proc = subprocess.run(
            [strace_bin, "-e", "trace=none", "--", "true"],
            capture_output=True,
            timeout=5,
        )
        return proc.returncode == 0
    except Exception:
        return False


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
            if (
                "/__pycache__/" in f"/{rel}/"
                or rel.startswith("__pycache__/")
                or rel == "__pycache__"
                or rel.startswith(".git/")
                or rel == ".git"
                or rel.startswith(".sfci/")
                or rel.startswith(".pytest_cache/")
                or rel.startswith(".venv/")
                or rel == ".venv"
                or "/.venv/" in f"/{rel}/"
                or rel.startswith("venv/")
                or rel == "venv"
                or "/venv/" in f"/{rel}/"
                or "/site-packages/" in f"/{rel}/"
                or rel.startswith("site-packages/")
            ):
                return None
            return rel
    except OSError:
        pass
    return None


def _empty_bucket() -> dict:
    return {"assets": set(), "dirReads": set(), "unskippable": False}


def _apply_syscall_line(
    pid: str,
    syscall: str,
    args_str: str,
    ret_str: str,
    repo_root: Path,
    base_cwd: Path,
    fd_to_dir: dict[tuple[str, str], str],
    bucket: dict,
    execve_state: list[int],
    *,
    skip_first_execve: bool = True,
) -> None:
    if syscall == "execve":
        execve_state[0] += 1
        if not skip_first_execve or execve_state[0] > 1:
            bucket["unskippable"] = True
        return

    if syscall in ("fork", "vfork"):
        bucket["unskippable"] = True
        return

    if syscall in ("clone", "clone3"):
        if "CLONE_THREAD" not in args_str:
            bucket["unskippable"] = True
        return

    if syscall == "connect":
        if "AF_INET" in args_str or "AF_INET6" in args_str or "AF_UNIX" in args_str:
            if "/var/run/nscd" not in args_str and "/run/systemd/" not in args_str:
                bucket["unskippable"] = True
        return

    if syscall in ("sendto", "recvfrom"):
        if "AF_INET" in args_str or "AF_INET6" in args_str:
            bucket["unskippable"] = True
        return

    if syscall in ("open", "openat"):
        quoted = _QUOTED_RE.findall(args_str)
        if not quoted:
            return
        rel = _rel_if_in_repo(quoted[0], repo_root, base_cwd)
        if rel is None:
            return
        if "O_DIRECTORY" in args_str:
            fd = ret_str.split()[0]
            if fd.isdigit():
                fd_to_dir[(pid, fd)] = rel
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
        fd = args_str.split(",", 1)[0].strip()
        rel_dir = fd_to_dir.get((pid, fd))
        if rel_dir is not None and rel_dir != ".":
            bucket["dirReads"].add(rel_dir)
        return

    if syscall in ("stat", "lstat", "newfstatat", "statx"):
        quoted = _QUOTED_RE.findall(args_str)
        if not quoted or not quoted[0]:
            return
        rel = _rel_if_in_repo(quoted[0], repo_root, base_cwd)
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
            if full.is_dir():
                bucket["dirReads"].add(rel)
            else:
                bucket["assets"].add(rel)
        return

    if syscall in ("readlink", "readlinkat"):
        quoted = _QUOTED_RE.findall(args_str)
        if not quoted:
            return
        rel = _rel_if_in_repo(quoted[0], repo_root, base_cwd)
        if rel and rel != "." and not rel.endswith(".py"):
            bucket["assets"].add(rel)


def parse_strace_log(log_text: str, repo_root: Path, cwd: Path | None = None) -> dict:
    repo_root = repo_root.resolve()
    base_cwd = (cwd or repo_root).resolve()
    bucket = _empty_bucket()
    fd_to_dir: dict[tuple[str, str], str] = {}
    execve_state = [0]

    for pid, syscall, args_str, ret_str in _reassemble_strace_lines(log_text):
        _apply_syscall_line(
            pid,
            syscall,
            args_str,
            ret_str,
            repo_root,
            base_cwd,
            fd_to_dir,
            bucket,
            execve_state,
            skip_first_execve=True,
        )

    return {
        "assets": sorted(bucket["assets"]),
        "dirReads": sorted(bucket["dirReads"]),
        "unskippable": bucket["unskippable"],
    }


def parse_strace_per_test(log_text: str, repo_root: Path, cwd: Path | None = None) -> dict[str, dict]:
    """Parse a marker-delimited strace log into per-test IO summaries keyed by marker ID."""
    repo_root = repo_root.resolve()
    base_cwd = (cwd or repo_root).resolve()
    per_test: dict[str, dict] = {}
    fd_to_dir: dict[tuple[str, str], str] = {}
    execve_state = [0]
    active_key: str | None = None

    for pid, syscall, args_str, ret_str in _reassemble_strace_lines(log_text):
        if syscall in ("stat", "lstat", "newfstatat", "statx"):
            quoted = _QUOTED_RE.findall(args_str)
            if quoted:
                raw_p = quoted[0]
                if raw_p.startswith(_START_MARKER_PREFIX):
                    active_key = raw_p[len(_START_MARKER_PREFIX) :]
                    per_test.setdefault(active_key, _empty_bucket())
                    continue
                if raw_p.startswith(_END_MARKER_PREFIX):
                    active_key = None
                    continue

        if active_key is not None:
            _apply_syscall_line(
                pid,
                syscall,
                args_str,
                ret_str,
                repo_root,
                base_cwd,
                fd_to_dir,
                per_test[active_key],
                execve_state,
                skip_first_execve=False,
            )

    return {
        k: {
            "assets": sorted(v["assets"]),
            "dirReads": sorted(v["dirReads"]),
            "unskippable": v["unskippable"],
        }
        for k, v in per_test.items()
    }


def trace_command_with_strace(
    cmd: list[str],
    repo_root: Path,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
) -> tuple[int, str, str, dict]:
    """Run cmd under strace on Linux and return (returncode, stdout, stderr, io_summary)."""
    strace_bin = shutil.which("strace")
    work_cwd = cwd or repo_root
    if not strace_bin:
        proc = subprocess.run(cmd, cwd=str(work_cwd), env=env, capture_output=True, text=True)
        return proc.returncode, proc.stdout, proc.stderr, {
            "assets": [],
            "dirReads": [],
            "unskippable": False,
            "straceAvailable": False,
        }

    with tempfile.NamedTemporaryFile(prefix="sfci-strace-", suffix=".log", delete=False) as tf:
        trace_path = Path(tf.name)
    try:
        full_cmd = [
            strace_bin,
            "-f",
            "-e",
            f"trace={SYSCALL_SPEC}",
            "-s",
            "256",
            "-o",
            str(trace_path),
            "--",
            *cmd,
        ]
        proc = subprocess.run(full_cmd, cwd=str(work_cwd), env=env, capture_output=True, text=True)
        log_text = trace_path.read_text(encoding="utf-8", errors="ignore") if trace_path.exists() else ""
        summary = parse_strace_log(log_text, repo_root, work_cwd)
        summary["straceAvailable"] = True
        return proc.returncode, proc.stdout, proc.stderr, summary
    finally:
        try:
            trace_path.unlink(missing_ok=True)
        except OSError:
            pass


def merge_strace_into_graph(
    log_path: Path,
    marker_map_path: Path,
    graph_path: Path,
    git_root: Path,
    scope_root: Path,
) -> None:
    """Merge per-test OS-boundary strace IO signals into a recorded graph.json."""
    import json
    from .runner import hash_dir_listing, hash_raw_file

    if not log_path.exists() or not marker_map_path.exists() or not graph_path.exists():
        return
    log_text = log_path.read_text(encoding="utf-8", errors="ignore")
    marker_to_nid: dict[str, str] = json.loads(marker_map_path.read_text(encoding="utf-8"))
    per_marker = parse_strace_per_test(log_text, git_root, scope_root)
    graph = json.loads(graph_path.read_text(encoding="utf-8"))

    nid_to_io: dict[str, dict] = {}
    for marker, io_data in per_marker.items():
        nid = marker_to_nid.get(marker)
        if nid:
            nid_to_io[nid] = io_data

    new_assets: set[str] = set()
    new_dirs: set[str] = set()
    for t in graph.get("tests", []):
        io_data = nid_to_io.get(t["id"])
        if not io_data:
            continue
        if io_data["assets"]:
            merged_assets = sorted(set(t["assets"]) | set(io_data["assets"]))
            t["assets"] = merged_assets
            new_assets.update(io_data["assets"])
        if io_data["dirReads"]:
            merged_dirs = sorted(set(t["dirReads"]) | set(io_data["dirReads"]))
            t["dirReads"] = merged_dirs
            new_dirs.update(io_data["dirReads"])
        if io_data["unskippable"]:
            t["unskippable"] = True

    asset_hashes = graph.setdefault("assetHashes", {})
    for rel in sorted(new_assets):
        if rel not in asset_hashes:
            asset_hashes[rel] = hash_raw_file(git_root / rel)

    dir_hashes = graph.setdefault("dirHashes", {})
    for rel in sorted(new_dirs):
        if rel not in dir_hashes:
            dir_hashes[rel] = hash_dir_listing(git_root / rel)

    graph_path.write_text(json.dumps(graph, indent=2) + "\n", encoding="utf-8")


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

