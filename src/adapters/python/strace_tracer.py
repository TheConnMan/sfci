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
    "getdents,getdents64,connect,sendto,recvfrom,execve,fork,vfork,clone"
)

_LINE_RE = re.compile(r"^(?:\[pid\s+(\d+)\]|(\d+))\s+(\w+)\((.*)\)\s+=\s+(.+)$")
_QUOTED_RE = re.compile(r'"((?:[^"\\]|\\.)*)"')


def _rel_if_in_repo(raw_path: str, repo_root: Path, cwd: Path) -> str | None:
    if not raw_path or raw_path.startswith("/proc/") or raw_path.startswith("/sys/"):
        return None
    try:
        p = Path(raw_path)
        if not p.is_absolute():
            p = cwd / p
        # Do not resolve final symlink so symlink paths themselves stay tracked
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
            ):
                return None
            return rel
    except OSError:
        pass
    return None


def parse_strace_log(log_text: str, repo_root: Path, cwd: Path | None = None) -> dict:
    repo_root = repo_root.resolve()
    base_cwd = (cwd or repo_root).resolve()

    assets: set[str] = set()
    dir_reads: set[str] = set()
    unskippable = False

    fd_to_dir: dict[tuple[str, str], str] = {}
    first_pid: str | None = None
    execve_count = 0

    for line in log_text.splitlines():
        m = _LINE_RE.match(line.strip())
        if not m:
            continue
        pid = m.group(1) or m.group(2) or "0"
        syscall = m.group(3)
        args_str = m.group(4)
        ret_str = m.group(5)

        if first_pid is None:
            first_pid = pid

        if syscall == "execve":
            execve_count += 1
            if execve_count > 1:
                unskippable = True
            continue

        if syscall in ("fork", "vfork"):
            unskippable = True
            continue

        if syscall == "clone":
            if "CLONE_THREAD" not in args_str:
                unskippable = True
            continue

        if syscall == "connect":
            if "AF_INET" in args_str or "AF_INET6" in args_str or "AF_UNIX" in args_str:
                # Ignore nscd / systemd-resolved system sockets outside repo
                if "/var/run/nscd" not in args_str and "/run/systemd/" not in args_str:
                    unskippable = True
            continue

        if syscall in ("sendto", "recvfrom"):
            # Network socket IO (e.g. reused pooled socket)
            if "AF_INET" in args_str or "AF_INET6" in args_str:
                unskippable = True
            continue

        if syscall in ("open", "openat"):
            quoted = _QUOTED_RE.findall(args_str)
            if not quoted:
                continue
            raw_p = quoted[0]
            rel = _rel_if_in_repo(raw_p, repo_root, base_cwd)
            if rel is None:
                continue
            if "O_DIRECTORY" in args_str:
                fd = ret_str.split()[0]
                if fd.isdigit():
                    fd_to_dir[(pid, fd)] = rel
                dir_reads.add(rel)
            elif "ENOENT" in ret_str:
                parent = str(Path(rel).parent).replace("\\", "/")
                dir_reads.add(parent)
                if not rel.endswith(".py"):
                    assets.add(rel)
            else:
                if not rel.endswith(".py") and rel != ".":
                    assets.add(rel)
            continue

        if syscall in ("getdents", "getdents64"):
            fd = args_str.split(",", 1)[0].strip()
            rel_dir = fd_to_dir.get((pid, fd))
            if rel_dir is not None:
                dir_reads.add(rel_dir)
            continue

        if syscall in ("stat", "lstat", "newfstatat", "statx"):
            quoted = _QUOTED_RE.findall(args_str)
            if not quoted:
                continue
            raw_p = quoted[0]
            if not raw_p:
                continue
            rel = _rel_if_in_repo(raw_p, repo_root, base_cwd)
            if rel is None or rel == ".":
                continue
            if "ENOENT" in ret_str:
                parent = str(Path(rel).parent).replace("\\", "/")
                dir_reads.add(parent)
                if not rel.endswith(".py"):
                    assets.add(rel)
            elif not rel.endswith(".py"):
                full = repo_root / rel
                if full.is_dir():
                    dir_reads.add(rel)
                else:
                    assets.add(rel)
            continue

        if syscall in ("readlink", "readlinkat"):
            quoted = _QUOTED_RE.findall(args_str)
            if not quoted:
                continue
            raw_p = quoted[0]
            rel = _rel_if_in_repo(raw_p, repo_root, base_cwd)
            if rel and rel != "." and not rel.endswith(".py"):
                assets.add(rel)

    return {
        "assets": sorted(assets),
        "dirReads": sorted(dir_reads),
        "unskippable": unskippable,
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
