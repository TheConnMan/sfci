"""
Path policy for exec'd child processes traced by strace.

A test that spawns `git`, a worker script, or a local server is only skippable when every
file the child touched is either tracked in the graph, produced inside the traced run, or part
of the read-only OS / interpreter install. Everything else fails open to `unskippable`.
"""
from __future__ import annotations

import os
import re
import site
import sys
from pathlib import Path

from .path_resolver import PathResolver

# Lookup data that libc, DNS, TLS, fonts, git, SELinux, and terminfo read in almost every process.
# The rest of /etc holds application config that can change behavior, so it is never exempt.
_ETC_LOOKUPS = (
    "/etc/alternatives",
    "/etc/apache/mime.types",
    "/etc/apache2/mime.types",
    "/etc/ca-certificates",
    "/etc/crypto-policies",
    "/etc/default/locale",
    "/etc/fonts",
    "/etc/gai.conf",
    "/etc/gitconfig",
    "/etc/group",
    "/etc/host.conf",
    "/etc/hosts",
    "/etc/httpd/conf/mime.types",
    "/etc/httpd/mime.types",
    "/etc/ld.so.cache",
    "/etc/ld.so.conf",
    "/etc/ld.so.conf.d",
    "/etc/ld.so.preload",
    "/etc/locale.alias",
    "/etc/localtime",
    "/etc/magic",
    "/etc/mime.types",
    "/etc/netsvc.conf",
    "/etc/nsswitch.conf",
    "/etc/os-release",
    "/etc/passwd",
    "/etc/pki",
    "/etc/protocols",
    "/etc/resolv.conf",
    "/etc/selinux",
    "/etc/services",
    "/etc/ssl",
    "/etc/svc.conf",
    "/etc/terminfo",
    "/etc/timezone",
    "/etc/ubuntu-fips",
)
_OS_ROOTS = (
    *_ETC_LOOKUPS,
    "/usr",
    "/lib",
    "/lib64",
    "/bin",
    "/sbin",
    "/proc",
    "/sys",
    "/dev",
    "/run/WSL",
    "/run/systemd",
    "/var/run/nscd",
    "/var/cache/fontconfig",
    "/var/lib/crypto-config",
)
_HOME_CACHE_ROOTS = (
    ".cache/ms-playwright",
    ".cache/fontconfig",
    ".cache/pip",
    ".local/share/fonts",
)
# Repository discovery walks every parent directory probing for these names.
_GIT_DISCOVERY_NAMES = {".git", "HEAD"}
# CPython startup probes `lib/python312.zip` next to every ancestor of the interpreter.
_PYTHON_ZIP_RE = re.compile(r"python\d+\.zip")
# Debian and Ubuntu link the system interpreter's startup hook here, so every child runs it.
_ETC_SITECUSTOMIZE_RE = re.compile(r"/etc/python3\.\d+/sitecustomize\.py")
_ETC_PYTHON_DIR_RE = re.compile(r"/etc/python3\.\d+")


def path_and_ancestors(path: str) -> list[str]:
    """Return an absolute normalized path followed by each of its ancestors up to '/'."""
    out = [path]
    while path not in ("/", ""):
        path = os.path.dirname(path)
        out.append(path)
    return out


def _prefix_aliases() -> list[str]:
    """Other spellings of the interpreter prefix along the `python` symlink chain.

    uv points a venv at `cpython-3.12-linux/bin/python`, itself a link to `cpython-3.12.4-linux`.
    """
    real_prefixes = {os.path.realpath(sys.prefix), os.path.realpath(sys.base_prefix)}
    aliases: list[str] = []
    hop = sys.executable
    for _ in range(8):
        prefix = os.path.dirname(os.path.dirname(hop))
        if os.path.realpath(prefix) in real_prefixes:
            aliases.append(prefix)
        if not os.path.islink(hop):
            break
        hop = os.path.normpath(os.path.join(os.path.dirname(hop), os.readlink(hop)))
    return aliases


class ChildPathPolicy:
    """Decide whether a path outside the repo is safe, hash-tracked, or an unknown input."""

    def __init__(self, repo_root: Path, repo_packages: set[str] | None = None):
        self.repo_root = str(repo_root)
        self.repo_packages = repo_packages or set()
        self.home = os.path.normpath(os.environ.get("HOME") or os.path.expanduser("~"))
        xdg = os.environ.get("XDG_CONFIG_HOME") or os.path.join(self.home, ".config")
        resolver = PathResolver()
        config_paths = [
            "/etc/gitattributes",
            os.path.join(self.home, ".gitconfig"),
            *(os.path.join(xdg, "git", name) for name in ("config", "attributes", "ignore")),
        ]
        # Dotfile managers symlink these, so each hop and the file it ends at is tracked as well
        self._tracked_config = {hop for p in config_paths for hop in resolver.spellings(p)}
        path_env = os.environ.get("PATH", "").split(os.pathsep)
        self.path_dirs = {hop for p in path_env if os.path.isabs(p) for hop in resolver.spellings(p)}
        roots = set(_OS_ROOTS)
        roots.update(os.path.join(self.home, rel) for rel in _HOME_CACHE_ROOTS)
        roots.update((sys.prefix, sys.base_prefix, sys.exec_prefix, sys.base_exec_prefix))
        roots.update(_prefix_aliases())
        # The adapter directory reaches children through the PYTHONPATH that sfci itself sets.
        roots.add(str(Path(__file__).resolve().parents[1]))
        if site.ENABLE_USER_SITE:
            roots.add(site.getusersitepackages())
        roots.update([os.path.realpath(r) for r in roots])
        self._safe_roots = {os.path.normpath(r) for r in roots} - {"/", self.home}
        # Exact sfci internal config files loaded by runner.py (never exempt the whole src/ tree).
        sfci_src_dir = Path(__file__).resolve().parents[3]
        self._sfci_internal_files: set[str] = set()
        for rel_internal in ("domain/secret-patterns.json", "adapters/shared/ambient-env-noise.json"):
            cand = sfci_src_dir / rel_internal
            self._sfci_internal_files.update(resolver.spellings(str(cand)))
        self.known_dirs: set[str] = set()
        for base in (self.repo_root, self.home, *self._safe_roots, *self.path_dirs):
            self.known_dirs.update(path_and_ancestors(base))
        for internal_file in self._sfci_internal_files:
            self.known_dirs.update(path_and_ancestors(os.path.dirname(internal_file)))

    def is_safe(self, path: str) -> bool:
        if path in self._sfci_internal_files or _ETC_PYTHON_DIR_RE.fullmatch(path) is not None:
            return True
        return any(p in self._safe_roots for p in path_and_ancestors(path))

    def shadows_repo_package(self, path: str) -> bool:
        """True for an installed (non-editable) copy of a package this repo owns."""
        for marker in ("/site-packages/", "/dist-packages/"):
            if marker in path:
                first = path.split(marker, 1)[1].split("/", 1)[0]
                return first.removesuffix(".py") in self.repo_packages
        return False

    def is_hash_tracked(self, path: str, missing: bool) -> bool:
        """Outside inputs recorded as absolute-path assets, so creating or editing them reruns the test.

        Covers git config and the system Python startup hook, plus negative lookups that nearly every tool performs: PATH
        probes, dotfiles under HOME, git's upward repository discovery, Python startup, and
        paths below a directory that does not exist at all (such as a stale library RPATH).
        """
        if path in self._tracked_config or _ETC_SITECUSTOMIZE_RE.fullmatch(path):
            return True
        if not missing:
            return False
        return (
            path.startswith(self.home + "/")
            or os.path.dirname(path) in self.path_dirs
            or os.path.basename(path) in _GIT_DISCOVERY_NAMES
            or _PYTHON_ZIP_RE.fullmatch(os.path.basename(path)) is not None
            or not os.path.lexists(os.path.dirname(path))
        )
