"""
sfci pytest plugin.

Usage:
  Record baseline graph:
    pytest -p pytest_sfci --sfci-record=.sfci/graph.json
  Select and run only affected tests:
    pytest -p pytest_sfci --sfci-select=.sfci/graph.json

Hooks into pytest's full setup -> call -> teardown lifecycle so async tests
(pytest-asyncio/anyio), fixtures, parametrized tests, and conftest.py are
tracked faithfully. Failed or skipped tests are never recorded into the graph.
"""
from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

from runner import PythonTracer, compute_transitive_imports, select_via_cli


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


class SfciPytestPlugin:
    def __init__(self, repo_root: Path, record_path: str | None, select_path: str | None):
        self.repo_root = repo_root.resolve()
        self.record_path = Path(record_path) if record_path else None
        self.select_path = Path(select_path) if select_path else None
        self.tracer: PythonTracer | None = PythonTracer(self.repo_root) if self.record_path else None

        self._import_funcs: set[tuple[str, str]] = set()
        self._import_assets: set[str] = set()
        self._import_dirs: set[str] = set()
        self._import_env: set[str] = set()
        self._import_unskippable = False

        self._transitive_cache: dict[str, set[str]] = {}
        self._item_start: dict[str, float] = {}
        self._item_phases: dict[str, dict[str, str]] = {}
        self._item_edges: dict[str, dict[str, Any]] = {}

        self._recorded_tests: list[dict] = []
        self._ref_sources: set[str] = set()
        self._ref_assets: set[str] = set()
        self._ref_dirs: set[str] = set()
        self._ref_env: set[str] = set()
        self._ref_test_files: set[str] = set()

        if self.tracer is not None:
            self.tracer.install()
            self.tracer.reset_current()
            self.tracer.start_capture()

    def _rel_item_file(self, item: Any) -> str:
        p = Path(str(item.path)).resolve()
        try:
            return str(p.relative_to(self.repo_root)).replace("\\", "/")
        except ValueError:
            return str(item.fspath)

    def _canonical_id(self, item: Any) -> str:
        return str(item.nodeid)

    def pytest_collection_finish(self, session: Any) -> None:
        if self.tracer is not None:
            self.tracer.stop_capture()
            self._import_funcs = set(self.tracer._current_funcs)
            self._import_assets = set(self.tracer._current_assets)
            self._import_dirs = set(self.tracer._current_dirs)
            self._import_env = set(self.tracer._current_env)
            self._import_unskippable = self.tracer._current_unskippable

    def pytest_collection_modifyitems(self, session: Any, config: Any, items: list[Any]) -> None:
        if not self.select_path or not self.select_path.exists():
            return
        graph = json.loads(self.select_path.read_text(encoding="utf-8"))
        discovered = [
            {
                "id": self._canonical_id(it),
                "file": self._rel_item_file(it),
                "name": it.name,
            }
            for it in items
        ]
        plan = select_via_cli(graph, self.repo_root, discovered_tests=discovered)
        if plan.get("runAll"):
            return
        selected_ids = {s["testId"] for s in plan.get("selected", [])}
        kept = []
        deselected = []
        for it in items:
            if self._canonical_id(it) in selected_ids:
                kept.append(it)
            else:
                deselected.append(it)
        if deselected:
            config.hook.pytest_deselected(items=deselected)
            items[:] = kept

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
        if self.tracer is None:
            return
        nid = self._canonical_id(item)
        if call.when == "teardown":
            self.tracer.stop_capture()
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
        nid = str(report.nodeid)
        phases = self._item_phases.setdefault(nid, {})
        phases[report.when] = report.outcome
        if report.when == "teardown":
            # Only record tests where setup, call, and teardown all passed
            if phases.get("setup") == "passed" and phases.get("call") == "passed" and phases.get("teardown") == "passed":
                edges = self._item_edges.pop(nid, None)
                if edges is None:
                    return
                tfile = nid.split("::", 1)[0]
                tname = nid.split("::", 1)[1] if "::" in nid else nid
                if tfile not in self._transitive_cache:
                    self._transitive_cache[tfile] = compute_transitive_imports(self.repo_root, tfile)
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
                self.record_path.parent.mkdir(parents=True, exist_ok=True)
                self.record_path.write_text(json.dumps(graph, indent=2) + "\n", encoding="utf-8")
        finally:
            self.tracer.uninstall()


def pytest_configure(config: Any) -> None:
    record_path = config.getoption("--sfci-record", default=None)
    select_path = config.getoption("--sfci-select", default=None)
    if record_path or select_path:
        repo_root = Path(str(config.rootpath))
        plugin = SfciPytestPlugin(repo_root, record_path, select_path)
        config.pluginmanager.register(plugin, name="sfci_plugin")
