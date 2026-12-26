"""
sfci pytest plugin (packaged under sfci_py so it never collides with user repo modules).

Usage:
  Record baseline graph:
    pytest -p sfci_py.pytest_sfci --sfci-record=.sfci/graph.json
  Select and run only affected tests:
    pytest -p sfci_py.pytest_sfci --sfci-select=.sfci/graph.json

Hooks into pytest_load_initial_conftests (before conftest.py executes!), pytest_fixture_setup
(caching fixture dependencies per fixture instance and propagating to every requesting test,
including module/session fixtures), and pytest's full setup -> call -> teardown lifecycle.
"""
from __future__ import annotations

import json
import math
import os
import random
import time
from pathlib import Path
from typing import Any

import pytest

from .runner import PythonTracer, compute_transitive_imports, get_git_root, select_via_cli

_NO_PARAM = object()


def pytest_addoption(parser: Any) -> None:
    group = parser.getgroup("sfci")
    group.addoption(
        "--sfci-record",
        action="store",
        default=None,
        help="Path to write sfci dependency graph JSON after a passing full run.",
    )
    group.addoption(
        "--sfci-select",
        action="store",
        default=None,
        help="Path to sfci dependency graph JSON to select only affected tests.",
    )
    group.addoption(
        "--sfci-canary-rate",
        action="store",
        type=float,
        default=0.0,
        help="Optional fraction (0.0 to 1.0) of skipped tests to run as canary audits.",
    )
    group.addoption(
        "--sfci-stats-out",
        action="store",
        default=None,
        help="Optional path to write JSON selection/execution stats.",
    )


def _validate_graph_shape(raw: Any) -> bool:
    if not isinstance(raw, dict):
        return False
    if raw.get("version") != 2 or "envHmacKey" in raw:
        return False
    required_dicts = ("meta", "globalHashes", "envSnapshot", "dirHashes", "fileHashes", "assetHashes", "testFileHashes")
    if not all(isinstance(raw.get(k), dict) for k in required_dicts):
        return False
    if not isinstance(raw.get("language"), str) or not isinstance(raw.get("baseCommit"), str):
        return False
    if not isinstance(raw.get("hmacKeyFingerprint"), str) or not isinstance(raw.get("tests"), list):
        return False
    return True


def _emit_strace_marker(kind: str, key: str) -> None:
    if not os.environ.get("SFCI_STRACE_MARKERS"):
        return
    try:
        os.lstat(f"/__sfci_test_{kind}__/{key}")
    except OSError:
        pass


class SfciPytestPlugin:
    def __init__(
        self,
        scope_root: Path,
        record_path: str | None,
        select_path: str | None,
        canary_rate: float = 0.0,
        stats_out: str | None = None,
    ):
        self.scope_root = scope_root.resolve()
        env_git = os.environ.get("SFCI_GIT_ROOT")
        self.git_root = Path(env_git).resolve() if env_git else get_git_root(self.scope_root)
        self.record_path = Path(record_path) if record_path else None
        self.select_path = Path(select_path) if select_path else None
        self.canary_rate = max(0.0, min(1.0, canary_rate))
        self.stats_out = Path(stats_out) if stats_out else None
        self.tracer: PythonTracer | None = (
            PythonTracer(self.scope_root, git_root=self.git_root) if self.record_path else None
        )

        self._import_funcs: set[tuple[str, str]] = set()
        self._import_assets: set[str] = set()
        self._import_dirs: set[str] = set()
        self._import_env: set[str] = set()
        self._import_unskippable = False

        # Fixture dependency cache: keyed by (id(fixturedef), param_repr)
        self._fixture_deps: dict[tuple[int, str], dict[str, Any]] = {}
        self._fixture_name_to_latest_key: dict[str, tuple[int, str]] = {}

        self._transitive_cache: dict[str, set[str]] = {}
        self._item_start: dict[str, float] = {}
        self._item_phases: dict[str, dict[str, str]] = {}
        self._item_edges: dict[str, dict[str, Any]] = {}
        self._test_marker_idx = 0
        self._marker_to_nid: dict[str, str] = {}

        self._recorded_tests: list[dict] = []
        self._ref_sources: set[str] = set()
        self._ref_assets: set[str] = set()
        self._ref_dirs: set[str] = set()
        self._ref_env: set[str] = set()
        self._ref_test_files: set[str] = set()

        self._stats: dict[str, Any] = {
            "totalTests": 0,
            "selectedTests": 0,
            "skippedTests": 0,
            "executedCount": 0,
            "runAll": False,
            "runAllReason": None,
        }

        if self.tracer is not None:
            self.tracer.install()
            self.tracer._in_collection = True
            self.tracer.reset_current()
            self.tracer.start_capture()

    def _rel_item_file(self, item: Any) -> str:
        p = Path(str(item.path)).resolve()
        try:
            return str(p.relative_to(self.git_root)).replace("\\", "/")
        except ValueError:
            return str(item.fspath)

    def _canonical_id(self, item: Any) -> str:
        rel_file = self._rel_item_file(item)
        raw_nid = str(item.nodeid)
        if "::" in raw_nid:
            _, suffix = raw_nid.split("::", 1)
            return f"{rel_file}::{suffix}"
        return rel_file

    def pytest_collection_finish(self, session: Any) -> None:
        if self.tracer is not None:
            self.tracer.stop_capture()
            self.tracer._in_collection = False
            self._import_funcs = set(self.tracer._current_funcs)
            self._import_assets = set(self.tracer._current_assets)
            self._import_dirs = set(self.tracer._current_dirs)
            self._import_env = set(self.tracer._current_env)
            self._import_unskippable = self.tracer._current_unskippable

    def pytest_collection_modifyitems(self, session: Any, config: Any, items: list[Any]) -> None:
        self._stats["totalTests"] = len(items)
        self._stats["selectedTests"] = len(items)
        if not self.select_path:
            return
        if not self.select_path.exists():
            self._stats["runAll"] = True
            self._stats["runAllReason"] = f"cache miss: {self.select_path} not found"
            return

        try:
            raw_graph = json.loads(self.select_path.read_text(encoding="utf-8"))
            if not _validate_graph_shape(raw_graph):
                self._stats["runAll"] = True
                self._stats["runAllReason"] = "invalid or incompatible graph schema"
                return
            discovered = [
                {
                    "id": self._canonical_id(it),
                    "file": self._rel_item_file(it),
                    "name": it.name,
                }
                for it in items
            ]
            plan = select_via_cli(self.select_path, self.scope_root, discovered_tests=discovered)
        except Exception as exc:
            # Fail open cleanly on any corrupt cache or CLI error
            self._stats["runAll"] = True
            self._stats["runAllReason"] = f"selection fail-open: {exc}"
            return

        if plan.get("runAll"):
            self._stats["runAll"] = True
            self._stats["runAllReason"] = plan.get("runAllReason")
            return

        selected_ids = {s["testId"] for s in plan.get("selected", [])}

        # Apply optional canary audit
        if self.canary_rate > 0:
            skipped_ids = [self._canonical_id(it) for it in items if self._canonical_id(it) not in selected_ids]
            if skipped_ids:
                canary_n = min(len(skipped_ids), max(1, math.ceil(len(skipped_ids) * self.canary_rate)))
                for cid in random.sample(skipped_ids, canary_n):
                    selected_ids.add(cid)

        kept = []
        deselected = []
        for it in items:
            if self._canonical_id(it) in selected_ids:
                kept.append(it)
            else:
                deselected.append(it)

        self._stats["selectedTests"] = len(kept)
        self._stats["skippedTests"] = len(deselected)
        self._stats["runAll"] = False

        if deselected:
            config.hook.pytest_deselected(items=deselected)
            items[:] = kept

    @pytest.hookimpl(hookwrapper=True)
    def pytest_fixture_setup(self, fixturedef: Any, request: Any):
        if self.tracer is None:
            yield
            return
        param = getattr(request, "param", _NO_PARAM)
        fkey = (id(fixturedef), repr(param))
        frame = self.tracer.push_dep_frame()
        self.tracer.start_capture()
        try:
            yield
        finally:
            self.tracer.pop_dep_frame()
            self._fixture_deps[fkey] = frame
            self._fixture_name_to_latest_key[fixturedef.argname] = fkey

    def pytest_runtest_setup(self, item: Any) -> None:
        if self.tracer is None:
            return
        nid = self._canonical_id(item)
        self._item_start[nid] = time.perf_counter()
        self._item_phases[nid] = {}
        self.tracer.reset_current()
        self.tracer._current_funcs.update(self._import_funcs)
        self.tracer._current_assets.update(self._import_assets)
        self.tracer._current_dirs.update(self._import_dirs)
        self.tracer._current_env.update(self._import_env)
        self.tracer._current_unskippable = self._import_unskippable

        # Propagate cached dependencies from already-initialized session/module/class fixtures
        for fname in getattr(item, "fixturenames", ()):
            fkey = self._fixture_name_to_latest_key.get(fname)
            if fkey is not None:
                cached = self._fixture_deps.get(fkey)
                if cached is not None:
                    self.tracer.merge_dep_frame(cached)

        marker = str(self._test_marker_idx)
        self._test_marker_idx += 1
        self._marker_to_nid[marker] = nid
        _emit_strace_marker("start", marker)
        self.tracer.start_capture()

    def pytest_runtest_call(self, item: Any) -> None:
        if self.tracer is None:
            return
        self.tracer.start_capture()

    def pytest_runtest_teardown(self, item: Any) -> None:
        if self.tracer is None:
            return
        self.tracer.start_capture()

    def pytest_runtest_makereport(self, item: Any, call: Any) -> None:
        if call.when == "call":
            self._stats["executedCount"] += 1
        if self.tracer is None:
            return
        nid = self._canonical_id(item)
        if call.when == "teardown":
            self.tracer.stop_capture()
            _emit_strace_marker("end", nid)
            self._item_edges[nid] = {
                "funcs": set(self.tracer._current_funcs),
                "assets": set(self.tracer._current_assets),
                "dirs": set(self.tracer._current_dirs),
                "env": set(self.tracer._current_env),
                "unskippable": self.tracer._current_unskippable,
            }

    def pytest_runtest_logreport(self, report: Any) -> None:
        if self.tracer is None:
            return
        # Match canonical id by resolving relative to git_root if needed
        raw_nid = str(report.nodeid)
        nid = raw_nid
        if nid not in self._item_phases and "::" in raw_nid:
            raw_file, suffix = raw_nid.split("::", 1)
            try:
                rel_file = str((self.scope_root / raw_file).resolve().relative_to(self.git_root)).replace("\\", "/")
                nid = f"{rel_file}::{suffix}"
            except ValueError:
                pass

        phases = self._item_phases.setdefault(nid, {})
        phases[report.when] = report.outcome
        if report.when == "teardown":
            if (
                phases.get("setup") == "passed"
                and phases.get("call") == "passed"
                and phases.get("teardown") == "passed"
            ):
                edges = self._item_edges.pop(nid, None)
                if edges is None:
                    return
                tfile = nid.split("::", 1)[0]
                tname = nid.split("::", 1)[1] if "::" in nid else nid
                if tfile not in self._transitive_cache:
                    self._transitive_cache[tfile] = compute_transitive_imports(self.git_root, tfile)
                dur_ms = round((time.perf_counter() - self._item_start.pop(nid, time.perf_counter())) * 1000, 2)
                test_mods = set(self._transitive_cache[tfile]) | {f for f, _ in edges["funcs"]}
                test_mods.discard(tfile)
                prod_funcs = sorted(f"{f}::{q}" for f, q in edges["funcs"] if f != tfile)

                self._ref_test_files.add(tfile)
                self._ref_sources.update(test_mods)
                self._ref_assets.update(edges["assets"])
                self._ref_dirs.update(edges["dirs"])
                self._ref_env.update(edges["env"])

                self._recorded_tests.append(
                    {
                        "id": nid,
                        "file": tfile,
                        "name": tname,
                        "durationMs": dur_ms,
                        "modules": sorted(test_mods),
                        "functions": prod_funcs,
                        "assets": sorted(edges["assets"]),
                        "envKeys": sorted(edges["env"]),
                        "dirReads": sorted(edges["dirs"]),
                        "unskippable": edges["unskippable"],
                    }
                )
            else:
                self._item_edges.pop(nid, None)
                self._item_start.pop(nid, None)

    def pytest_sessionfinish(self, session: Any, exitstatus: int) -> None:
        if self.stats_out is not None:
            self.stats_out.parent.mkdir(parents=True, exist_ok=True)
            self.stats_out.write_text(json.dumps(self._stats, indent=2) + "\n", encoding="utf-8")

        if self.tracer is None:
            return
        try:
            if self.record_path and exitstatus == 0:
                graph = self.tracer.build_graph(
                    recorded_tests=self._recorded_tests,
                    referenced_sources=self._ref_sources,
                    referenced_assets=self._ref_assets,
                    referenced_dirs=self._ref_dirs,
                    referenced_env=self._ref_env,
                    referenced_test_files=self._ref_test_files,
                )
                marker_map_path = os.environ.get("SFCI_STRACE_MARKER_MAP")
                if marker_map_path:
                    Path(marker_map_path).write_text(
                        json.dumps(self._marker_to_nid), encoding="utf-8"
                    )
                self.record_path.parent.mkdir(parents=True, exist_ok=True)
                self.record_path.write_text(json.dumps(graph, indent=2) + "\n", encoding="utf-8")
        finally:
            self.tracer.uninstall()


def _parse_arg_value(args: list[str], flag: str) -> str | None:
    prefix = f"{flag}="
    for i, a in enumerate(args):
        if a.startswith(prefix):
            return a[len(prefix) :]
        if a == flag and i + 1 < len(args):
            return args[i + 1]
    return None


def _register_plugin_once(config: Any, raw_args: list[str] | None = None) -> None:
    if config.pluginmanager.has_plugin("sfci_plugin"):
        return
    record_path = config.getoption("--sfci-record", default=None)
    select_path = config.getoption("--sfci-select", default=None)
    canary_rate = config.getoption("--sfci-canary-rate", default=0.0) or 0.0
    stats_out = config.getoption("--sfci-stats-out", default=None)
    if raw_args is not None:
        record_path = record_path or _parse_arg_value(raw_args, "--sfci-record")
        select_path = select_path or _parse_arg_value(raw_args, "--sfci-select")
        stats_out = stats_out or _parse_arg_value(raw_args, "--sfci-stats-out")
        raw_canary = _parse_arg_value(raw_args, "--sfci-canary-rate")
        if raw_canary is not None:
            try:
                canary_rate = float(raw_canary)
            except ValueError:
                pass
    if record_path or select_path:
        scope_root = Path(str(config.rootpath))
        plugin = SfciPytestPlugin(
            scope_root,
            record_path,
            select_path,
            canary_rate=float(canary_rate),
            stats_out=stats_out,
        )
        config.pluginmanager.register(plugin, name="sfci_plugin")


@pytest.hookimpl(tryfirst=True)
def pytest_load_initial_conftests(early_config: Any, parser: Any, args: Any) -> None:
    """Install tracer BEFORE any conftest.py files are imported or executed."""
    _register_plugin_once(early_config, list(args) if args is not None else None)


def pytest_configure(config: Any) -> None:
    _register_plugin_once(config)
