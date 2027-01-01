"""Kernel-accurate path resolution for syscalls parsed out of a strace log."""
from __future__ import annotations

import os


class PathResolver:
    """Resolve paths the way the kernel does, following each symlink before applying `..`.

    Collapsing `link/../data` lexically names `data`, but with `link -> actual/sub` the kernel
    opens `actual/data`. Symlinks created during the trace may be gone by merge time, so those
    are remembered from the log and take precedence over what is on disk now.
    """

    _MAX_HOPS = 40

    def __init__(self) -> None:
        self._created_links: dict[str, str] = {}
        self._disk_links: dict[str, str | None] = {}
        self._cache: dict[str, tuple[str, tuple[str, ...]]] = {}
        self._spellings_cache: dict[str, list[str]] = {}

    def add_link(self, link: str, target: str) -> None:
        self._created_links[link] = target
        self._cache.clear()
        self._spellings_cache.clear()

    def move_link(self, old: str, new: str) -> None:
        """Follow a rename, so an atomically swapped symlink resolves from its final name."""
        target = self._created_links.get(old)
        if target is not None:
            self.add_link(new, target)
        elif self._created_links.pop(new, None) is not None:
            self._cache.clear()
            self._spellings_cache.clear()

    def _link_target(self, path: str) -> str | None:
        created = self._created_links.get(path)
        if created is not None:
            return created
        if path not in self._disk_links:
            try:
                self._disk_links[path] = os.readlink(path)
            except (OSError, ValueError):
                self._disk_links[path] = None
        return self._disk_links[path]

    def resolve(self, path: str) -> tuple[str, tuple[str, ...]]:
        """Return the real path plus every symlink crossed on the way, each by its own location."""
        cached = self._cache.get(path)
        if cached is not None:
            return cached
        pending = path.split("/")[::-1]
        real = ""
        crossed: dict[str, None] = {}
        hops = 0
        while pending:
            part = pending.pop()
            if part in ("", "."):
                continue
            if part == "..":
                real = real.rpartition("/")[0]
                continue
            candidate = f"{real}/{part}"
            target = None if candidate.startswith("/proc/") else self._link_target(candidate)
            hops += target is not None
            if target is None or hops > self._MAX_HOPS:
                real = candidate
                continue
            crossed[candidate] = None
            if target.startswith("/"):
                real = ""
            pending.extend(target.split("/")[::-1])
        result = (real or "/", tuple(crossed))
        self._cache[path] = result
        return result

    def spellings(self, path: str) -> list[str]:
        """Every location whose state decides what `path` opens: its own name, crossed links, real path."""
        cached = self._spellings_cache.get(path)
        if cached is not None:
            return cached
        real, crossed = self.resolve(path)
        parent, _, name = path.rstrip("/").rpartition("/")
        if ".." in path.split("/"):
            # Lexical collapsing would name an unrelated file, so spell it from the real parent
            named = real if name in ("", ".", "..") else os.path.join(self.resolve(parent or "/")[0], name)
        else:
            named = os.path.normpath(path)
        result = list(dict.fromkeys((named, *crossed, real)))
        self._spellings_cache[path] = result
        return result
