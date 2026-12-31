"""
Chaining sitecustomize.py bootstrap for sfci Python server tracing.

When prepended to PYTHONPATH, Python automatically imports this module on interpreter
startup. It:
  1. Delegates to any existing user `sitecustomize` module elsewhere on `sys.path`
     (skipping this bootstrap directory to prevent recursion).
  2. Auto-installs `sfci_py.server_tracer` (including DB, template, static asset, and
     framework hooks) whenever `SFCI_TRACE_MODE=record`.
"""
from __future__ import annotations

import importlib.machinery
import importlib.util
import os
import sys
from pathlib import Path

_THIS_DIR = os.path.realpath(os.path.dirname(__file__))


def _chain_existing_sitecustomize() -> None:
    """Find and execute the next `sitecustomize` module on sys.path after this bootstrap dir."""
    remaining_paths: list[str] = []
    for entry in sys.path:
        try:
            real_entry = os.path.realpath(entry) if entry else os.path.realpath(os.getcwd())
        except OSError:
            continue
        if real_entry == _THIS_DIR:
            continue
        remaining_paths.append(entry)

    spec = importlib.machinery.PathFinder.find_spec("sitecustomize", remaining_paths)
    if spec is None or spec.loader is None:
        return
    if spec.origin and os.path.realpath(spec.origin) == os.path.realpath(__file__):
        return

    mod = importlib.util.module_from_spec(spec)
    # Preserve sys.modules['sitecustomize'] as the chained module after execution
    spec.loader.exec_module(mod)
    # Copy user attributes into this module's namespace so callers inspecting
    # `import sitecustomize; sitecustomize.FOO` see them too.
    this_mod = sys.modules.get(__name__)
    if this_mod is not None:
        for attr, val in vars(mod).items():
            if not attr.startswith("__"):
                setattr(this_mod, attr, val)


def _auto_install_sfci_server_tracer() -> None:
    if os.environ.get("SFCI_TRACE_MODE") != "record":
        return
    # Ensure `src/adapters/python` (parent of `sfci_py`) is importable
    adapter_root = str(Path(__file__).resolve().parents[2])
    if adapter_root not in sys.path:
        sys.path.insert(0, adapter_root)
    from sfci_py.server_tracer import auto_install_if_recording

    auto_install_if_recording()


_auto_install_sfci_server_tracer()
_chain_existing_sitecustomize()
