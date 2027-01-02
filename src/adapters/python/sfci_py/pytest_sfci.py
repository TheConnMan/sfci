"""
sfci pytest plugin (packaged under sfci_py so it never collides with user repo modules).

Usage:
  Record baseline graph:
    pytest -p sfci_py.pytest_sfci --sfci-record=.sfci/graph.json
  Select and run only affected tests:
    pytest -p sfci_py.pytest_sfci --sfci-select=.sfci/graph.json
  Record only the tests named in a JSON list (incremental record):
    pytest -p sfci_py.pytest_sfci --sfci-record=out.json --sfci-incremental-select=ids.json

Hooks into pytest_load_initial_conftests (before conftest.py executes!), pytest_fixture_setup
(caching fixture dependencies per fixture instance and propagating to every requesting test,
including module/session fixtures), and pytest's full setup -> call -> teardown lifecycle.
"""
from __future__ import annotations

import json
import math
import os
import random
import secrets
import shutil
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

import pytest

from .browser_tracer import (
    POLYGLOT_JS_EXTS,
    BrowserTracer,
    finalize_e2e_via_cli,
    get_spawned_cli_pids,
    hash_polyglot_files,
)
from .runner import (
    PythonTracer,
    _emit_strace_scope,
    _new_dep_frame,
    compute_transitive_imports,
    find_leaked_secret_in_json,
    get_git_root,
    merge_frame_into,
    safe_write_graph_json,
    scrub_secret_values_in_graph,
    select_via_cli,
)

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
        "--sfci-incremental-select",
        action="store",
        default=None,
        help="Path to a JSON list of canonical test IDs; every other collected test is deselected.",
    )
    group.addoption(
        "--sfci-collect-out",
        action="store",
        default=None,
        help="Path to write the collected tests as JSON [{id, file, name}], for use with --collect-only.",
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
    group.addoption(
        "--sfci-e2e",
        action="store",
        default=None,
        help="Enable E2E distributed tracing mode: auto (default), true, or false.",
    )


def _normalize_e2e_mode(raw: str | None) -> str:
    val = (raw or os.environ.get("SFCI_INPUT_E2E") or os.environ.get("SFCI_E2E") or "auto").strip().lower()
    if val in ("true", "1", "yes", "on"):
        return "true"
    if val in ("false", "0", "no", "off"):
        return "false"
    return "auto"


def _collector_has_spans(collector_dir: Path | None) -> bool:
    if collector_dir is None or not collector_dir.is_dir():
        return False
    for p in collector_dir.iterdir():
        if p.is_file() and p.suffix in (".ndjson", ".jsonl") and p.stat().st_size > 0:
            return True
    return False


def _collect_server_assets(collector_dir: Path | None) -> set[str]:
    assets: set[str] = set()
    if collector_dir is None or not collector_dir.is_dir():
        return assets
    for p in sorted(collector_dir.iterdir()):
        if not p.is_file() or p.suffix not in (".ndjson", ".jsonl"):
            continue
        try:
            for line in p.read_text(encoding="utf-8", errors="ignore").splitlines():
                line = line.strip()
                if not line:
                    continue
                obj = json.loads(line)
                if isinstance(obj, dict):
                    for a in obj.get("assets") or ():
                        if isinstance(a, str):
                            assets.add(a)
        except (OSError, json.JSONDecodeError):
            continue
    return assets


def _validate_graph_shape(raw: Any) -> bool:
    if not isinstance(raw, dict):
        return False
    if raw.get("version") != 3 or "envHmacKey" in raw:
        return False
    required_dicts = ("meta", "globalHashes", "envSnapshot", "dirHashes", "fileHashes", "assetHashes", "testFileHashes")
    if not all(isinstance(raw.get(k), dict) for k in required_dicts):
        return False
    if not isinstance(raw.get("language"), str) or not isinstance(raw.get("baseCommit"), str):
        return False
    if not isinstance(raw.get("hmacKeyFingerprint"), str) or not isinstance(raw.get("tests"), list):
        return False
    return True


def _xdist_shard_dir(base_path: Path) -> Path:
    return Path(f"{base_path}.shards")


def _scrubbed_id_map(ids: list[str]) -> dict[str, str]:
    """Map raw test IDs to the scrubbed form stored in the graph."""
    uniq = sorted(set(ids))
    probes = [{"id": i, "name": "", "unskippable": False} for i in uniq]
    scrub_secret_values_in_graph({"tests": probes})
    return {raw: str(probe["id"]) for raw, probe in zip(uniq, probes)}


def _scrub_marker_test_ids(markers: dict[str, Any]) -> dict[str, Any]:
    """Redact secrets from test IDs in a strace marker map, matching the IDs scrubbed in the graph."""
    nids = sorted(set(markers["tests"].values()) | set(markers["testFixtures"]))
    probes = [{"id": nid, "name": "", "unskippable": False} for nid in nids]
    scrub_secret_values_in_graph({"tests": probes})
    safe_ids = {nid: probe["id"] for nid, probe in zip(nids, probes)}
    fixtures: dict[str, set[str]] = {}
    for nid, fkeys in markers["testFixtures"].items():
        fixtures.setdefault(safe_ids[nid], set()).update(fkeys)
    return {
        **markers,
        "tests": {mkey: safe_ids[nid] for mkey, nid in markers["tests"].items()},
        "testFixtures": {nid: sorted(fkeys) for nid, fkeys in fixtures.items()},
    }


def _write_worker_shard(shard_dir: Path, worker_id: str, shard: dict[str, Any]) -> bool:
    """Scrub and write a worker shard; on a residual leak write nothing so its tests rerun."""
    scrub_secret_values_in_graph({"tests": shard["recordedTests"]})
    shard["straceMarkers"] = _scrub_marker_test_ids(shard["straceMarkers"])
    payload = json.dumps(shard, indent=2) + "\n"
    final_shard = shard_dir / f"worker-{worker_id}.json"
    tmp_shard = shard_dir / f"worker-{worker_id}.json.tmp"
    leaked_key = find_leaked_secret_in_json(payload)
    if leaked_key is not None:
        sys.stderr.write(
            f"sfci: warning: xdist worker shard matched secret-like env value ({leaked_key}); "
            "skipping shard write to prevent secret leakage.\n"
        )
        final_shard.unlink(missing_ok=True)
        tmp_shard.unlink(missing_ok=True)
        return False
    shard_dir.mkdir(parents=True, exist_ok=True)
    tmp_shard.write_text(payload, encoding="utf-8")
    tmp_shard.replace(final_shard)
    return True


def _detect_xdist_role(config: Any) -> tuple[bool, bool, str | None]:
    """Return (is_worker, is_controller, worker_id) for pytest-xdist."""
    worker_id = os.environ.get("PYTEST_XDIST_WORKER")
    if not worker_id and hasattr(config, "workerinput"):
        wi = getattr(config, "workerinput", None)
        if isinstance(wi, dict) and wi.get("workerid"):
            worker_id = str(wi["workerid"])
        else:
            worker_id = f"pid-{os.getpid()}"
    if worker_id:
        return True, False, worker_id
    opt = getattr(config, "option", None)
    numproc = getattr(opt, "numprocesses", None) if opt is not None else None
    is_controller = numproc not in (None, 0, "0", False, "")
    return False, is_controller, None


def merge_xdist_shards(
    shard_dir: Path,
    record_path: Path,
    scope_root: Path,
    git_root: Path,
    marker_map_path: Path | None = None,
) -> dict:
    """Merge per-worker xdist shard JSONs into canonical graph.json and strace marker map."""
    recorded_tests: list[dict] = []
    ref_sources: set[str] = set()
    ref_assets: set[str] = set()
    ref_dirs: set[str] = set()
    ref_env: set[str] = set()
    ref_runtime_env: set[str] = set()
    ref_test_files: set[str] = set()

    merged_tests_markers: dict[str, str] = {}
    merged_file_markers: dict[str, str] = {}
    merged_mod_markers: dict[str, str] = {}
    merged_conftest_markers: list[str] = []
    merged_test_fixtures: dict[str, set[str]] = {}
    merged_exempt_addrs: set[tuple[str, int]] = set()
    merged_cli_pids: set[str] = set()

    e2e_active = False
    all_client_requests: list[dict[str, Any]] = []
    all_token_meta: dict[str, dict[str, Any]] = {}
    all_promoted_js_files: set[str] = set()
    all_js_file_hashes: dict[str, Any] = {}
    extra_collector_dirs: set[Path] = set()

    if shard_dir.is_dir():
        for shard_file in sorted(shard_dir.glob("worker-*.json")):
            try:
                shard = json.loads(shard_file.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            if not isinstance(shard, dict):
                continue
            recorded_tests.extend(shard.get("recordedTests", []))
            ref_sources.update(shard.get("refSources", []))
            ref_assets.update(shard.get("refAssets", []))
            ref_dirs.update(shard.get("refDirs", []))
            ref_env.update(shard.get("refEnv", []))
            ref_runtime_env.update(shard.get("refRuntimeEnv", []))
            ref_test_files.update(shard.get("refTestFiles", []))

            if shard.get("e2eActive"):
                e2e_active = True
            if isinstance(shard.get("clientRequests"), list):
                all_client_requests.extend(shard["clientRequests"])
            if isinstance(shard.get("tokenMeta"), dict):
                all_token_meta.update(shard["tokenMeta"])
            if isinstance(shard.get("promotedJsFiles"), list):
                all_promoted_js_files.update(shard["promotedJsFiles"])
            if isinstance(shard.get("jsFileHashes"), dict):
                all_js_file_hashes.update(shard["jsFileHashes"])
            cdir_raw = shard.get("collectorDir")
            if isinstance(cdir_raw, str) and cdir_raw:
                p = Path(cdir_raw)
                if p.is_dir():
                    extra_collector_dirs.add(p)

            sm = shard.get("straceMarkers")
            if isinstance(sm, dict):
                if isinstance(sm.get("tests"), dict):
                    merged_tests_markers.update(sm["tests"])
                if isinstance(sm.get("files"), dict):
                    merged_file_markers.update(sm["files"])
                if isinstance(sm.get("modules"), dict):
                    merged_mod_markers.update(sm["modules"])
                if isinstance(sm.get("conftestMarkers"), list):
                    merged_conftest_markers.extend(sm["conftestMarkers"])
                if isinstance(sm.get("testFixtures"), dict):
                    for nid, fkeys in sm["testFixtures"].items():
                        if isinstance(fkeys, list):
                            merged_test_fixtures.setdefault(nid, set()).update(fkeys)
                if isinstance(sm.get("exemptDriverAddrs"), list):
                    for pair in sm["exemptDriverAddrs"]:
                        if isinstance(pair, list) and len(pair) == 2:
                            merged_exempt_addrs.add((str(pair[0]), int(pair[1])))
                if isinstance(sm.get("sfciCliPids"), list):
                    for cpid in sm["sfciCliPids"]:
                        if str(cpid).isdigit():
                            merged_cli_pids.add(str(cpid))

    recorded_tests.sort(key=lambda t: str(t.get("id", "")))

    e2e_spans_dir = shard_dir / "e2e-spans"
    env_cdir = os.environ.get("SFCI_TRACE_COLLECTOR_DIR")
    if env_cdir and Path(env_cdir).is_dir():
        extra_collector_dirs.add(Path(env_cdir))
    if not e2e_active and (
        _collector_has_spans(e2e_spans_dir) or any(_collector_has_spans(d) for d in extra_collector_dirs)
    ):
        e2e_active = True

    if e2e_active and recorded_tests:
        with tempfile.TemporaryDirectory(prefix="sfci-xdist-e2e-") as td:
            combined_dir = Path(td)
            seen_names: set[str] = set()
            for src_dir in [e2e_spans_dir, *sorted(extra_collector_dirs)]:
                if not src_dir.is_dir():
                    continue
                for sf in sorted(src_dir.iterdir()):
                    if not sf.is_file() or sf.suffix not in (".ndjson", ".jsonl"):
                        continue
                    dest_name = sf.name
                    if dest_name in seen_names:
                        dest_name = f"{len(seen_names)}-{sf.name}"
                    seen_names.add(dest_name)
                    shutil.copy2(sf, combined_dir / dest_name)

            mutator_by_id = {
                t["id"]: t["mutatorEdges"]
                for t in recorded_tests
                if "mutatorEdges" in t
            }
            merge_res = finalize_e2e_via_cli(
                git_root,
                spans_dir=combined_dir,
                tests=recorded_tests,
                client_requests=all_client_requests,
                token_map=all_token_meta,
            )
            if isinstance(merge_res.get("jsFileHashes"), dict):
                all_js_file_hashes.update(merge_res["jsFileHashes"])
            merged_tests = merge_res.get("tests")
            if isinstance(merged_tests, list):
                for mt in merged_tests:
                    if mt["id"] in mutator_by_id:
                        mt["mutatorEdges"] = mutator_by_id[mt["id"]]
                    if all_promoted_js_files:
                        mod_set = set(mt.get("modules") or ())
                        mt["assets"] = [
                            a
                            for a in mt.get("assets", ())
                            if not (a in all_promoted_js_files and a in mod_set)
                        ]
                    mt["envKeys"] = [
                        k for k in mt.get("envKeys", ()) if not str(k).startswith("SFCI_TRACE_")
                    ]
                recorded_tests = merged_tests
                ref_sources = {
                    m
                    for t in recorded_tests
                    for m in (
                        *t.get("modules", ()),
                        *(fn.rsplit("::", 1)[0] for fn in t.get("functions", ())),
                    )
                }
                ref_assets = {a for t in recorded_tests for a in t.get("assets", ())}
                ref_dirs = {d for t in recorded_tests for d in t.get("dirReads", ())}
                ref_env = {e for t in recorded_tests for e in t.get("envKeys", ())}

    builder = PythonTracer(scope_root, git_root=git_root)
    builder._runtime_env_keys.update(ref_runtime_env)
    graph = builder.build_graph(
        recorded_tests=recorded_tests,
        referenced_sources=ref_sources,
        referenced_assets=ref_assets,
        referenced_dirs=ref_dirs,
        referenced_env=ref_env,
        referenced_test_files=ref_test_files,
    )
    polyglot_mods = sorted(m for m in ref_sources if m.endswith(POLYGLOT_JS_EXTS))
    if polyglot_mods:
        missing = [m for m in polyglot_mods if m not in all_js_file_hashes]
        if missing:
            all_js_file_hashes.update(hash_polyglot_files(git_root, missing))
        for rel, fh_val in all_js_file_hashes.items():
            graph["fileHashes"][rel] = fh_val
    if all_promoted_js_files:
        still_assets = {a for t in graph.get("tests", ()) for a in t.get("assets", ())}
        for rel in all_promoted_js_files:
            if rel not in still_assets:
                graph["assetHashes"].pop(rel, None)
    if e2e_active:
        graph["meta"]["e2eMode"] = True

    if marker_map_path is not None:
        marker_map_path.parent.mkdir(parents=True, exist_ok=True)
        marker_payload: dict[str, Any] = {
            "tests": merged_tests_markers,
            "files": merged_file_markers,
            "modules": merged_mod_markers,
            "conftestMarkers": merged_conftest_markers,
            "testFixtures": {
                nid: sorted(fkeys) for nid, fkeys in merged_test_fixtures.items() if fkeys
            },
        }
        if merged_exempt_addrs:
            marker_payload["exemptDriverAddrs"] = [[h, p] for h, p in sorted(merged_exempt_addrs)]
        merged_cli_pids.update(get_spawned_cli_pids())
        if merged_cli_pids:
            marker_payload["sfciCliPids"] = sorted(merged_cli_pids)
        marker_map_path.write_text(json.dumps(marker_payload), encoding="utf-8")
    safe_write_graph_json(record_path, graph)
    shutil.rmtree(shard_dir, ignore_errors=True)
    return graph


class _LazyE2eImportHook:
    """Lightweight sys.meta_path hook that activates E2E tracing only when playwright or server_tracer loads."""

    def __init__(self, plugin: Any) -> None:
        self._plugin = plugin
        self._triggered = False

    def find_spec(self, fullname: str, path: Any, target: Any = None) -> Any:
        if self._triggered or not (
            fullname == "playwright"
            or fullname.startswith("playwright.")
            or fullname == "sfci_py.server_tracer"
        ):
            return None
        self._triggered = True
        try:
            sys.meta_path.remove(self)
        except ValueError:
            pass
        # Delegate to the real finder and install the Playwright patch right after the
        # triggering module finishes executing, so sys.modules["playwright"] is never
        # clobbered by a re-entrant import and in-test lazy imports are patched immediately.
        spec = None
        for finder in list(sys.meta_path):
            find_spec_fn = getattr(finder, "find_spec", None)
            if find_spec_fn is None:
                continue
            try:
                spec = find_spec_fn(fullname, path, target)
            except Exception:
                continue
            if spec is not None:
                break
        if spec is not None and spec.loader is not None and hasattr(spec.loader, "exec_module"):
            orig_loader = spec.loader
            plugin = self._plugin

            class _PostExecLoader:
                def create_module(self, s: Any) -> Any:
                    fn = getattr(orig_loader, "create_module", None)
                    return fn(s) if fn is not None else None

                def exec_module(self, module: Any) -> None:
                    orig_loader.exec_module(module)
                    plugin._on_e2e_module_import()

                def __getattr__(self, name: str) -> Any:
                    return getattr(orig_loader, name)

            spec.loader = _PostExecLoader()  # type: ignore[assignment]
            return spec
        self._plugin._on_e2e_module_import()
        return None


class SfciPytestPlugin:
    def __init__(
        self,
        scope_root: Path,
        record_path: str | None,
        select_path: str | None,
        canary_rate: float = 0.0,
        stats_out: str | None = None,
        xdist_worker_id: str | None = None,
        is_xdist_controller: bool = False,
        incremental_ids_path: str | None = None,
        collect_out: str | None = None,
        e2e_mode: str | None = None,
    ):
        self.scope_root = scope_root.resolve()
        env_git = os.environ.get("SFCI_GIT_ROOT")
        self.git_root = Path(env_git).resolve() if env_git else get_git_root(self.scope_root)
        self.record_path = Path(record_path) if record_path else None
        self.select_path = Path(select_path) if select_path else None
        self.incremental_ids_path = Path(incremental_ids_path) if incremental_ids_path else None
        self.collect_out = Path(collect_out) if collect_out else None
        self.canary_rate = max(0.0, min(1.0, canary_rate))
        self.stats_out = Path(stats_out) if stats_out else None
        self.e2e_mode = _normalize_e2e_mode(e2e_mode)
        self._xdist_worker_id = xdist_worker_id
        self._is_xdist_worker = xdist_worker_id is not None
        self._is_xdist_controller = is_xdist_controller
        self._marker_prefix = f"{xdist_worker_id}:" if xdist_worker_id else ""

        self.browser_tracer: BrowserTracer | None = None
        self.server_tracer: Any | None = None
        self._collector_dir: Path | None = None
        self._owns_collector_dir = False
        self._saved_e2e_env: dict[str, str | None] = {}
        self._lazy_e2e_hook: _LazyE2eImportHook | None = None
        self._pending_pw_patch = False
        self._token_seq = 0
        self._item_tokens: dict[str, str] = {}
        self._token_meta: dict[str, dict[str, Any]] = {}
        self._session_setup_spans: dict[str, dict[str, Any]] = {}
        self._fixture_setup_id: dict[tuple[int, str], str] = {}
        self._session_setup_dependents: dict[str, set[str]] = {}
        self._active_session_setup_id: str | None = None

        if self._is_xdist_controller:
            if self.record_path is not None:
                shutil.rmtree(_xdist_shard_dir(self.record_path), ignore_errors=True)
            if self.stats_out is not None:
                shutil.rmtree(_xdist_shard_dir(self.stats_out), ignore_errors=True)

        self.tracer: PythonTracer | None = (
            PythonTracer(self.scope_root, git_root=self.git_root, marker_prefix=self._marker_prefix)
            if (self.record_path and not self._is_xdist_controller and not self.collect_out)
            else None
        )

        self._conftest_frame: dict[str, Any] = _new_dep_frame()
        self._file_import_deps: dict[str, dict[str, Any]] = {}
        self._active_collect_frames: dict[str, tuple[str, dict[str, Any]]] = {}

        # Fixture dependency cache: keyed by (id(fixturedef), param_repr)
        self._fixture_deps: dict[tuple[int, str], dict[str, Any]] = {}
        self._fixture_latest_by_id: dict[int, tuple[int, str]] = {}
        self._fixture_strace_key: dict[tuple[int, str], str] = {}
        self._orig_getfixturevalue: Any = None

        self._transitive_cache: dict[str, set[str]] = {}
        self._item_start: dict[str, float] = {}
        self._item_phases: dict[str, dict[str, str]] = {}
        self._item_edges: dict[str, dict[str, Any]] = {}
        self._item_own_frames: dict[str, dict[str, Any]] = {}
        self._item_fixture_names: dict[str, tuple[str, ...]] = {}
        self._item_strace_fixtures: dict[str, set[str]] = {}
        self._current_nid: str | None = None

        self._test_marker_idx = 0
        self._file_marker_idx = 0
        self._fix_marker_idx = 0
        self._test_strace_markers: dict[str, str] = {}
        self._file_strace_markers: dict[str, str] = {}
        self._active_test_marker: dict[str, str] = {}
        self._active_file_marker: dict[str, str] = {}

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
            "skippedRuntimeCount": 0,
            "runAll": False,
            "runAllReason": None,
        }

        if self.tracer is not None:
            self.tracer.install()
            self._install_getfixturevalue_hook()
            st_mod = sys.modules.get("sfci_py.server_tracer")
            server_tracer_active = st_mod is not None and getattr(st_mod, "_ACTIVE_SERVER_TRACER", None) is not None
            if self.e2e_mode == "true" or (
                self.e2e_mode == "auto"
                and (
                    "playwright" in sys.modules
                    or server_tracer_active
                    or os.environ.get("SFCI_TRACE_MODE") == "record"
                    or bool(os.environ.get("SFCI_TRACE_COLLECTOR_DIR"))
                )
            ):
                self._setup_e2e_recording(defer_pw_patch=False)
            elif self.e2e_mode == "auto":
                self._lazy_e2e_hook = _LazyE2eImportHook(self)
                sys.meta_path.insert(0, self._lazy_e2e_hook)
            self.tracer._in_collection = True
            self.tracer.reset_current()
            self.tracer.start_capture()

    def _bind_active_test_token(self, nid: str) -> str:
        tok = self._item_tokens.get(nid)
        if tok is None:
            self._token_seq += 1
            worker_tag = self._xdist_worker_id or "w0"
            tok = f"t-{worker_tag}-{self._token_seq}"
            self._item_tokens[nid] = tok
            self._token_meta[tok] = {
                "testId": nid,
                "workerId": worker_tag,
                "order": self._token_seq,
                "startedAtMs": int(time.time() * 1000),
            }
        if self.browser_tracer is not None:
            self.browser_tracer.begin_test(tok)
        return tok

    def _on_e2e_module_import(self) -> None:
        if self._lazy_e2e_hook is not None:
            try:
                sys.meta_path.remove(self._lazy_e2e_hook)
            except ValueError:
                pass
            self._lazy_e2e_hook = None
        if self.browser_tracer is None:
            # Patch Playwright immediately inside the meta_path hook so a test that
            # lazily imports `sync_playwright` inside its body is traced on its very first run.
            self._setup_e2e_recording(defer_pw_patch=False)
            if self.browser_tracer is not None and not self.browser_tracer._pw_patched:
                self._pending_pw_patch = True
        if self.browser_tracer is not None:
            if self._active_session_setup_id is not None:
                self.browser_tracer.begin_test(self._active_session_setup_id)
            elif self._current_nid is not None:
                self._bind_active_test_token(self._current_nid)

    def _ensure_pw_patched(self) -> None:
        if self._pending_pw_patch and self.browser_tracer is not None:
            if self.browser_tracer.try_patch_playwright():
                self._pending_pw_patch = False

    def _setup_e2e_recording(self, *, defer_pw_patch: bool = False) -> None:
        """Prepare E2E trace collector dir, server bootstrap PYTHONPATH, and BrowserTracer."""
        if self.browser_tracer is not None:
            return
        existing_cdir = os.environ.get("SFCI_TRACE_COLLECTOR_DIR")
        strace_cdir = os.environ.get("SFCI_STRACE_E2E_COLLECTOR_DIR")
        if existing_cdir:
            self._collector_dir = Path(existing_cdir)
            self._collector_dir.mkdir(parents=True, exist_ok=True)
        elif strace_cdir:
            self._collector_dir = Path(strace_cdir)
            self._collector_dir.mkdir(parents=True, exist_ok=True)
        else:
            self._collector_dir = Path(tempfile.mkdtemp(prefix="sfci-e2e-spans-"))
            self._owns_collector_dir = True

        bootstrap_dir = str(Path(__file__).resolve().parent / "bootstrap")
        for key in ("SFCI_TRACE_COLLECTOR_DIR", "SFCI_TRACE_NONCE", "SFCI_TRACE_MODE", "PYTHONPATH"):
            self._saved_e2e_env[key] = os.environ.get(key)

        os.environ["SFCI_TRACE_COLLECTOR_DIR"] = str(self._collector_dir)
        if not os.environ.get("SFCI_TRACE_NONCE"):
            os.environ["SFCI_TRACE_NONCE"] = secrets.token_hex(12)
        os.environ["SFCI_TRACE_MODE"] = "record"

        cur_pp = os.environ.get("PYTHONPATH", "")
        pp_parts = [p for p in cur_pp.split(os.pathsep) if p]
        if bootstrap_dir not in pp_parts:
            os.environ["PYTHONPATH"] = os.pathsep.join([bootstrap_dir, *pp_parts])

        self.browser_tracer = BrowserTracer(self.git_root)
        if defer_pw_patch:
            self.browser_tracer._installed = True
            self.browser_tracer._install_http_client_hooks()
            self.browser_tracer._install_subprocess_hooks()
            self._pending_pw_patch = True
        else:
            self.browser_tracer.install()

        # In-process Python web servers (Flask/Werkzeug/FastAPI/Starlette/Django/
        # wsgiref/aiohttp) started inside pytest fixtures run in this already-running
        # process (or an xdist worker), so bootstrap/sitecustomize.py never executes
        # here. Install ServerTracer directly with in_process=True so request/boot
        # spans are emitted for the pytest process itself. The distinct
        # sys.monitoring tool_id coexists with PythonTracer's tool_id.
        from .server_tracer import ServerTracer, get_active_server_tracer

        active_st = get_active_server_tracer()
        if active_st is not None:
            active_st.in_process = True
            active_st._internal_port_check = self.browser_tracer.is_internal_port
            self.server_tracer = active_st
        else:
            st = ServerTracer(
                repo_root=self.git_root,
                collector_dir=self._collector_dir,
                nonce=os.environ.get("SFCI_TRACE_NONCE"),
                in_process=True,
                is_internal_port=self.browser_tracer.is_internal_port,
            )
            st.install()
            self.server_tracer = st

    def _flush_server_tracer(self) -> None:
        if self.server_tracer is not None:
            try:
                self.server_tracer.flush()
            except Exception:
                pass

    def _teardown_e2e_recording(self) -> None:
        if self._lazy_e2e_hook is not None:
            try:
                sys.meta_path.remove(self._lazy_e2e_hook)
            except ValueError:
                pass
            self._lazy_e2e_hook = None
        self._pending_pw_patch = False
        self._flush_server_tracer()
        if self.server_tracer is not None:
            try:
                self.server_tracer.uninstall()
            finally:
                self.server_tracer = None
        if self.browser_tracer is not None:
            try:
                self.browser_tracer.uninstall()
            finally:
                self.browser_tracer = None
        for key, prev in self._saved_e2e_env.items():
            if prev is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = prev
        self._saved_e2e_env.clear()
        if self._owns_collector_dir and self._collector_dir is not None:
            shutil.rmtree(self._collector_dir, ignore_errors=True)
            self._collector_dir = None
            self._owns_collector_dir = False

    def _install_getfixturevalue_hook(self) -> None:
        plugin = self
        orig = pytest.FixtureRequest.getfixturevalue
        self._orig_getfixturevalue = orig

        def wrapped_getfixturevalue(req_self: Any, argname: str) -> Any:
            val = orig(req_self, argname)
            if plugin.tracer is not None and plugin.tracer._active:
                fdefs_map = getattr(req_self, "_fixture_defs", None)
                fd = fdefs_map.get(argname) if isinstance(fdefs_map, dict) else None
                if fd is None:
                    arg2 = getattr(req_self, "_arg2fixturedefs", None)
                    defs = arg2.get(argname) if isinstance(arg2, dict) else None
                    if defs:
                        fd = defs[-1]
                if fd is not None:
                    fkey = plugin._fixture_latest_by_id.get(id(fd))
                    if fkey is not None:
                        cached = plugin._fixture_deps.get(fkey)
                        if cached is not None:
                            plugin.tracer.merge_dep_frame(cached)
                        fix_mkey = plugin._fixture_strace_key.get(fkey)
                        if fix_mkey is not None and plugin._current_nid is not None:
                            plugin._item_strace_fixtures.setdefault(plugin._current_nid, set()).add(fix_mkey)
            return val

        pytest.FixtureRequest.getfixturevalue = wrapped_getfixturevalue  # type: ignore[method-assign]

    def _uninstall_getfixturevalue_hook(self) -> None:
        if self._orig_getfixturevalue is not None:
            pytest.FixtureRequest.getfixturevalue = self._orig_getfixturevalue  # type: ignore[method-assign]
            self._orig_getfixturevalue = None

    def _ancestor_conftest_frames(self, tfile: str) -> list[dict[str, Any]]:
        """Import frames of conftest.py files that actually govern tfile.

        Collection-time activity (every test module import, plugin load) is
        flushed into a global bucket during collection. Merging that bucket
        into every test let one directory's conftest, or any module import,
        taint the whole suite. A test only inherits the conftest.py files
        in its own directory chain, whose import frames are recorded by
        exec_module like any other module.
        """
        if self.tracer is None:
            return []
        frames: list[dict[str, Any]] = []
        parts = tfile.split("/")[:-1]
        chain = ["/".join(parts[: i + 1]) for i in range(len(parts))]
        candidates = [f"{directory}/conftest.py" for directory in reversed(chain)]
        candidates.append("conftest.py")
        used_global_fallback = False
        for candidate in candidates:
            frame = self.tracer._conftest_import_frames.get(
                candidate
            ) or self.tracer.get_module_import_frame(candidate)
            if frame is not None:
                frames.append(frame)
            elif not used_global_fallback and (self.git_root / candidate).is_file():
                # A governing conftest was imported before the exec_module
                # hook could record its frame. Fail open to the old global
                # collection bucket for this test only.
                frames.append(self._conftest_frame)
                used_global_fallback = True
        return frames

    def _flush_current_to_conftest(self) -> None:
        if self.tracer is None:
            return
        merge_frame_into(self._conftest_frame, self.tracer.snapshot_current())
        self.tracer.reset_current()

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

    def pytest_collectstart(self, collector: Any) -> None:
        if self.tracer is None:
            return
        if isinstance(collector, pytest.Module):
            self._flush_current_to_conftest()
            rel_file = self._rel_item_file(collector)
            frame = self.tracer.push_dep_frame()
            self._active_collect_frames[str(collector.nodeid)] = (rel_file, frame)
            fmkey = f"{self._marker_prefix}file:{self._file_marker_idx}"
            self._file_marker_idx += 1
            self._file_strace_markers[fmkey] = rel_file
            self._active_file_marker[str(collector.nodeid)] = fmkey
            _emit_strace_scope("push", fmkey)
            self.tracer.start_capture()

    def pytest_collectreport(self, report: Any) -> None:
        if self.tracer is None:
            return
        fmkey = self._active_file_marker.pop(str(report.nodeid), None)
        if fmkey is not None:
            _emit_strace_scope("pop", fmkey)
        entry = self._active_collect_frames.pop(str(report.nodeid), None)
        if entry is not None:
            rel_file, _ = entry
            frame = self.tracer.pop_dep_frame()
            existing = self._file_import_deps.get(rel_file)
            if existing is None:
                self._file_import_deps[rel_file] = frame
            else:
                merge_frame_into(existing, frame)
            self.tracer.reset_current()

    def pytest_collection_finish(self, session: Any) -> None:
        self._ensure_pw_patched()
        if self.tracer is not None:
            self.tracer.stop_capture()
            self._flush_current_to_conftest()
            self.tracer._in_collection = False
        if self.collect_out is not None:
            self.collect_out.write_text(json.dumps(self._describe_items(session.items)), encoding="utf-8")

    def _describe_items(self, items: list[Any]) -> list[dict[str, str]]:
        # Discovered IDs must use the graph form, where secret-bearing
        # parameters are redacted, so selection can match recorded tests.
        probes = [
            {"id": self._canonical_id(it), "name": it.name, "unskippable": False} for it in items
        ]
        scrub_secret_values_in_graph({"tests": probes})
        return [
            {
                "id": str(probe["id"]),
                "file": self._rel_item_file(it),
                "name": str(probe["name"]),
            }
            for it, probe in zip(items, probes)
        ]

    def _keep_only(self, config: Any, items: list[Any], selected_ids: set[str]) -> None:
        """Deselect every collected item whose canonical ID is not selected."""
        scrubbed = _scrubbed_id_map([self._canonical_id(it) for it in items]) if items else {}
        kept = []
        deselected = []
        for it in items:
            cid = self._canonical_id(it)
            (kept if cid in selected_ids or scrubbed.get(cid, cid) in selected_ids else deselected).append(it)

        self._stats["selectedTests"] = len(kept)
        self._stats["skippedTests"] = len(deselected)
        self._stats["runAll"] = False

        if deselected:
            # On partial selection runs, disable pytest-cov fail-under so healthy repos
            # with --cov-fail-under in addopts do not falsely fail zero-impact PRs.
            if hasattr(config.option, "cov_fail_under"):
                config.option.cov_fail_under = None
            if hasattr(config.option, "no_cov"):
                config.option.no_cov = True
            config.hook.pytest_deselected(items=deselected)
            items[:] = kept

    @pytest.hookimpl(trylast=True)
    def pytest_collection_modifyitems(self, session: Any, config: Any, items: list[Any]) -> None:
        self._stats["totalTests"] = len(items)
        self._stats["selectedTests"] = len(items)
        if self.incremental_ids_path is not None:
            ids = json.loads(self.incremental_ids_path.read_text(encoding="utf-8"))
            self._keep_only(config, items, set(ids))
            return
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
            plan = select_via_cli(
                self.select_path, self.scope_root, discovered_tests=self._describe_items(items)
            )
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

        # Apply optional canary audit (seeded deterministically so xdist workers agree)
        if self.canary_rate > 0:
            scrubbed_ids = _scrubbed_id_map([self._canonical_id(it) for it in items]) if items else {}
            skipped_ids = sorted(
                cid
                for it in items
                if (cid := self._canonical_id(it)) not in selected_ids
                and scrubbed_ids.get(cid, cid) not in selected_ids
            )
            if skipped_ids:
                canary_n = min(len(skipped_ids), max(1, math.ceil(len(skipped_ids) * self.canary_rate)))
                rng = random.Random(f"{raw_graph.get('baseCommit', '')}:{len(items)}")
                for cid in rng.sample(skipped_ids, canary_n):
                    selected_ids.add(cid)

        self._keep_only(config, items, selected_ids)

    @pytest.hookimpl(hookwrapper=True)
    def pytest_fixture_setup(self, fixturedef: Any, request: Any):
        if self.tracer is None:
            yield
            return
        self._ensure_pw_patched()
        param = getattr(request, "param", _NO_PARAM)
        fkey = (id(fixturedef), repr(param))
        fix_mkey = f"{self._marker_prefix}fix:{self._fix_marker_idx}"
        self._fix_marker_idx += 1
        frame = self.tracer.push_dep_frame()
        _emit_strace_scope("push", fix_mkey)
        self.tracer.start_capture()

        is_session_fixture = getattr(fixturedef, "scope", None) == "session"
        setup_id: str | None = None
        prev_bt_token: str | None = None
        prev_setup_id = self._active_session_setup_id
        if is_session_fixture:
            setup_id = f"__suite_setup__:{getattr(fixturedef, 'argname', 'session')}:{self._fix_marker_idx}"
            self._active_session_setup_id = setup_id
            if self.browser_tracer is not None:
                prev_bt_token = self.browser_tracer.active_token
                self.browser_tracer.begin_test(setup_id)

        try:
            yield
        finally:
            self._active_session_setup_id = prev_setup_id
            if is_session_fixture and self.browser_tracer is not None and setup_id is not None:
                bucket = self.browser_tracer.end_test(setup_id)
                if prev_bt_token is not None:
                    self.browser_tracer.begin_test(prev_bt_token)
                elif self._current_nid is not None:
                    self._bind_active_test_token(self._current_nid)
                self._fixture_setup_id[fkey] = setup_id
                if (
                    bucket.assets
                    or bucket.storage_state_assets
                    or bucket.scripts
                    or bucket.unskippable
                    or self.browser_tracer.used
                ):
                    self._session_setup_spans[setup_id] = {
                        "kind": "suite_setup",
                        "setupId": setup_id,
                        "assets": sorted(bucket.assets | set(frame["assets"])),
                        "dirReads": sorted(frame["dirs"]),
                        "envKeys": sorted(frame["env"]),
                        "modules": sorted({f for f, _ in frame["funcs"]}),
                        "functions": sorted(f"{f}::{q}" for f, q in frame["funcs"]),
                        **(
                            {"storageStateAssets": sorted(bucket.storage_state_assets)}
                            if bucket.storage_state_assets
                            else {}
                        ),
                        **(
                            {
                                "unskippable": True,
                                **(
                                    {
                                        "unskippableReason": bucket.unskippable_reason
                                        or frame.get("unskippable_reason")
                                    }
                                    if (bucket.unskippable_reason or frame.get("unskippable_reason"))
                                    else {}
                                ),
                            }
                            if (bucket.unskippable or frame["unskippable"])
                            else {}
                        ),
                    }
            _emit_strace_scope("pop", fix_mkey)
            self.tracer.pop_dep_frame()
            self._fixture_deps[fkey] = frame
            self._fixture_latest_by_id[id(fixturedef)] = fkey
            self._fixture_strace_key[fkey] = fix_mkey

    @pytest.hookimpl(tryfirst=True)
    def pytest_runtest_setup(self, item: Any) -> None:
        if self.tracer is None:
            return
        self._ensure_pw_patched()
        nid = self._canonical_id(item)
        self._current_nid = nid
        self._item_start[nid] = time.perf_counter()
        self._item_phases[nid] = {}
        self._item_fixture_names[nid] = tuple(getattr(item, "fixturenames", ()))
        self._item_strace_fixtures.setdefault(nid, set())
        self.tracer.reset_current()
        self._item_own_frames[nid] = self.tracer.push_dep_frame()

        if self.browser_tracer is not None:
            self._bind_active_test_token(nid)

        tmkey = f"{self._marker_prefix}test:{self._test_marker_idx}"
        self._test_marker_idx += 1
        self._test_strace_markers[tmkey] = nid
        self._active_test_marker[nid] = tmkey
        _emit_strace_scope("push", tmkey)
        self.tracer.start_capture()

    def pytest_runtest_call(self, item: Any) -> None:
        if self.tracer is None:
            return
        if (
            self.browser_tracer is not None
            and self._current_nid is not None
            and self.browser_tracer.active_token is None
        ):
            self._bind_active_test_token(self._current_nid)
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
            if self.browser_tracer is not None:
                tok = self._item_tokens.get(nid)
                if tok is not None:
                    self.browser_tracer.end_test(tok)
                    meta = self._token_meta.get(tok)
                    if meta is not None:
                        meta["endedAtMs"] = int(time.time() * 1000)
            tmkey = self._active_test_marker.pop(nid, None)
            if tmkey is not None:
                _emit_strace_scope("pop", tmkey)
            self._current_nid = None
            own_frame = self._item_own_frames.pop(nid, None)
            if own_frame is not None:
                self.tracer.pop_dep_frame()
            tfile = self._rel_item_file(item)
            merged = self.tracer.snapshot_current()
            for src_frame in (
                *self._ancestor_conftest_frames(tfile),
                self._file_import_deps.get(tfile),
            ):
                if src_frame is not None:
                    merge_frame_into(merged, src_frame)

            # Resolve exact FixtureDef identities for this item (no global name clobbering)
            resolved_fdefs: dict[int, Any] = {}
            req = getattr(item, "_request", None)
            req_fdefs = getattr(req, "_fixture_defs", None)
            if isinstance(req_fdefs, dict):
                for fd in req_fdefs.values():
                    resolved_fdefs[id(fd)] = fd
            finfo = getattr(item, "_fixtureinfo", None)
            name2fdefs = getattr(finfo, "name2fixturedefs", None)
            callspec = getattr(item, "callspec", None)
            callspec_params = getattr(callspec, "params", {}) if callspec is not None else {}
            for fname in self._item_fixture_names.pop(nid, ()):
                fd = req_fdefs.get(fname) if isinstance(req_fdefs, dict) else None
                if fd is None and isinstance(name2fdefs, dict):
                    defs = name2fdefs.get(fname)
                    if defs:
                        fd = defs[-1]
                if fd is not None:
                    resolved_fdefs[id(fd)] = fd

            for fd_id, fd in resolved_fdefs.items():
                argname = getattr(fd, "argname", None)
                fkey = None
                if argname in callspec_params:
                    cand = (fd_id, repr(callspec_params[argname]))
                    if cand in self._fixture_deps:
                        fkey = cand
                if fkey is None:
                    fkey = self._fixture_latest_by_id.get(fd_id)
                if fkey is not None:
                    cached = self._fixture_deps.get(fkey)
                    if cached is not None:
                        merge_frame_into(merged, cached)
                    fix_mkey = self._fixture_strace_key.get(fkey)
                    if fix_mkey is not None:
                        self._item_strace_fixtures.setdefault(nid, set()).add(fix_mkey)
                    setup_id = self._fixture_setup_id.get(fkey)
                    if setup_id is not None:
                        self._session_setup_dependents.setdefault(setup_id, set()).add(nid)

            merged["own"] = own_frame or merged
            self._item_edges[nid] = merged

    def pytest_runtest_logreport(self, report: Any) -> None:
        if report.when == "setup" and report.skipped:
            self._stats["skippedRuntimeCount"] += 1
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
            passed_full = (
                phases.get("setup") == "passed"
                and phases.get("call") == "passed"
                and phases.get("teardown") == "passed"
            )
            skipped_clean = (
                phases.get("setup") == "skipped" and phases.get("teardown") == "passed"
            ) or (
                phases.get("setup") == "passed"
                and phases.get("call") == "skipped"
                and phases.get("teardown") == "passed"
            )
            if passed_full or skipped_clean:
                edges = self._item_edges.pop(nid, None)
                if edges is None:
                    return
                tfile = nid.split("::", 1)[0]
                tname = nid.split("::", 1)[1] if "::" in nid else nid
                if tfile not in self._transitive_cache:
                    self._transitive_cache[tfile] = compute_transitive_imports(self.git_root, tfile)
                dur_ms = round((time.perf_counter() - self._item_start.pop(nid, time.perf_counter())) * 1000, 2)
                # Merge cached per-module import frames transitively (fixes sys.modules cache hits across files)
                seen_import_mods: set[str] = set()
                mod_queue = list(set(self._transitive_cache[tfile]) | {f for f, _ in edges["funcs"]})
                while mod_queue:
                    m = mod_queue.pop()
                    if m == tfile or m in seen_import_mods:
                        continue
                    seen_import_mods.add(m)
                    mframe = self.tracer.get_module_import_frame(m)
                    if mframe is not None:
                        merge_frame_into(edges, mframe)
                        for nf, _ in mframe["funcs"]:
                            if nf != tfile and nf not in seen_import_mods:
                                mod_queue.append(nf)

                touched_mods = set(self._transitive_cache[tfile]) | {f for f, _ in edges["funcs"]}
                touched_mods.discard(tfile)
                mutator_edges = None
                if passed_full:
                    own = edges.pop("own", edges)
                    self.tracer.apply_prior_mutator_state(touched_mods, edges)
                    mutator_edges = self.tracer.record_test_mutator_state(own)

                test_mods = set(self._transitive_cache[tfile]) | {f for f, _ in edges["funcs"]}
                test_mods.discard(tfile)
                prod_funcs = sorted(f"{f}::{q}" for f, q in edges["funcs"] if f != tfile)

                if edges["scopes"]:
                    self._item_strace_fixtures.setdefault(nid, set()).update(edges["scopes"])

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
                        **(
                            {"unskippableReason": edges["unskippable_reason"]}
                            if edges.get("unskippable_reason")
                            else {}
                        ),
                        **({"skipped": True} if not passed_full else {}),
                        **({"mutatorEdges": mutator_edges} if mutator_edges else {}),
                    }
                )
            else:
                self._item_edges.pop(nid, None)
                self._item_start.pop(nid, None)

    def pytest_sessionfinish(self, session: Any, exitstatus: int) -> None:
        # Flush in-process server spans to the collector BEFORE any xdist shard
        # merge, finalize-e2e, or worker teardown reads the collector directory.
        self._flush_server_tracer()
        if self.stats_out is not None:
            if self._is_xdist_worker:
                stats_shards = _xdist_shard_dir(self.stats_out)
                stats_shards.mkdir(parents=True, exist_ok=True)
                (stats_shards / f"worker-{self._xdist_worker_id}.json").write_text(
                    json.dumps(self._stats, indent=2) + "\n", encoding="utf-8"
                )
            elif self._is_xdist_controller:
                stats_shards = _xdist_shard_dir(self.stats_out)
                merged_stats = dict(self._stats)
                if stats_shards.is_dir():
                    worker_files = sorted(stats_shards.glob("worker-*.json"))
                    if worker_files:
                        first = True
                        exec_sum = 0
                        skip_rt_sum = 0
                        for wf in worker_files:
                            try:
                                ws = json.loads(wf.read_text(encoding="utf-8"))
                            except (OSError, json.JSONDecodeError):
                                continue
                            if not isinstance(ws, dict):
                                continue
                            if first:
                                for k in ("totalTests", "selectedTests", "skippedTests", "runAll", "runAllReason"):
                                    if k in ws:
                                        merged_stats[k] = ws[k]
                                first = False
                            exec_sum += int(ws.get("executedCount", 0))
                            skip_rt_sum += int(ws.get("skippedRuntimeCount", 0))
                        merged_stats["executedCount"] = exec_sum
                        merged_stats["skippedRuntimeCount"] = skip_rt_sum
                    shutil.rmtree(stats_shards, ignore_errors=True)
                self.stats_out.parent.mkdir(parents=True, exist_ok=True)
                self.stats_out.write_text(json.dumps(merged_stats, indent=2) + "\n", encoding="utf-8")
            else:
                self.stats_out.parent.mkdir(parents=True, exist_ok=True)
                self.stats_out.write_text(json.dumps(self._stats, indent=2) + "\n", encoding="utf-8")

        if self._is_xdist_controller:
            if self.record_path is not None:
                shard_dir = _xdist_shard_dir(self.record_path)
                if exitstatus == 0 and shard_dir.is_dir():
                    mm = os.environ.get("SFCI_STRACE_MARKER_MAP")
                    merge_xdist_shards(
                        shard_dir,
                        self.record_path,
                        self.scope_root,
                        self.git_root,
                        marker_map_path=Path(mm) if mm else None,
                    )
                else:
                    shutil.rmtree(shard_dir, ignore_errors=True)
            return

        if self.tracer is None:
            return
        try:
            if self.record_path and exitstatus == 0:
                strace_markers = {
                    "tests": self._test_strace_markers,
                    "files": self._file_strace_markers,
                    "modules": self.tracer._mod_strace_markers,
                    "conftestMarkers": self.tracer._conftest_strace_markers,
                    "testFixtures": {
                        nid: sorted(fkeys) for nid, fkeys in self._item_strace_fixtures.items() if fkeys
                    },
                }
                e2e_active = (
                    self.e2e_mode == "true"
                    or (self.browser_tracer is not None and self.browser_tracer.used)
                    or _collector_has_spans(self._collector_dir)
                )
                if self._is_xdist_worker:
                    shard_dir = _xdist_shard_dir(self.record_path)
                    shard_payload: dict[str, Any] = {
                        "workerId": self._xdist_worker_id,
                        "recordedTests": self._recorded_tests,
                        "refSources": sorted(self._ref_sources),
                        "refAssets": sorted(self._ref_assets),
                        "refDirs": sorted(self._ref_dirs),
                        "refEnv": sorted(self._ref_env),
                        "refRuntimeEnv": sorted(self.tracer._runtime_env_keys),
                        "refTestFiles": sorted(self._ref_test_files),
                        "straceMarkers": strace_markers,
                    }
                    if e2e_active:
                        if self.browser_tracer is not None:
                            self.browser_tracer.flush_contacted_servers()
                        browser_spans: list[dict[str, Any]] = []
                        client_requests: list[dict[str, Any]] = []
                        js_file_hashes: dict[str, Any] = {}
                        promoted_js_files: set[str] = set()
                        if self.browser_tracer is not None:
                            known_server_assets = _collect_server_assets(self._collector_dir)
                            browser_spans, js_file_hashes, promoted_js_files = (
                                self.browser_tracer.resolve_and_build_browser_spans(
                                    self._token_meta,
                                    known_server_assets=known_server_assets,
                                    setup_spans=self._session_setup_spans,
                                )
                            )
                            client_requests = self.browser_tracer.get_client_requests()
                            exempt = sorted(self.browser_tracer.get_exempt_driver_addrs())
                            if exempt:
                                strace_markers["exemptDriverAddrs"] = [[h, p] for h, p in exempt]

                        setup_spans: list[dict[str, Any]] = []
                        for sid, sspan in self._session_setup_spans.items():
                            deps = sorted(self._session_setup_dependents.get(sid, ()))
                            entry = dict(sspan)
                            if deps:
                                entry["dependentTestIds"] = deps
                            setup_spans.append(entry)

                        e2e_spans_dir = shard_dir / "e2e-spans"
                        e2e_spans_dir.mkdir(parents=True, exist_ok=True)
                        extra_spans = [*browser_spans, *setup_spans]
                        if extra_spans:
                            extra_path = e2e_spans_dir / f"browser-{self._xdist_worker_id}-{os.getpid()}.ndjson"
                            with open(extra_path, "a", encoding="utf-8") as fh:
                                for sp in extra_spans:
                                    fh.write(json.dumps(sp) + "\n")
                        if self._collector_dir is not None and self._collector_dir.is_dir():
                            if self._owns_collector_dir:
                                for sf in sorted(self._collector_dir.iterdir()):
                                    if sf.is_file() and sf.suffix in (".ndjson", ".jsonl"):
                                        dest = e2e_spans_dir / sf.name
                                        if dest.exists():
                                            dest = e2e_spans_dir / f"{self._xdist_worker_id}-{sf.name}"
                                        shutil.copy2(sf, dest)
                            else:
                                shard_payload["collectorDir"] = str(self._collector_dir)

                        shard_payload["e2eActive"] = True
                        shard_payload["clientRequests"] = client_requests
                        shard_payload["tokenMeta"] = self._token_meta
                        shard_payload["promotedJsFiles"] = sorted(promoted_js_files)
                        shard_payload["jsFileHashes"] = js_file_hashes
                        cli_pids = get_spawned_cli_pids()
                        if cli_pids:
                            strace_markers["sfciCliPids"] = cli_pids

                    _write_worker_shard(
                        shard_dir,
                        str(self._xdist_worker_id),
                        shard_payload,
                    )
                    return

                js_file_hashes: dict[str, Any] = {}
                promoted_js_files: set[str] = set()
                if e2e_active and self._collector_dir is not None and self._recorded_tests:
                    if self.browser_tracer is not None:
                        self.browser_tracer.flush_contacted_servers()
                    browser_buckets: dict[str, dict[str, Any]] | None = None
                    url_to_rel: dict[str, str] | None = None
                    client_requests: list[dict[str, Any]] = []
                    if self.browser_tracer is not None:
                        known_server_assets = _collect_server_assets(self._collector_dir)
                        browser_buckets, url_to_rel = (
                            self.browser_tracer.prepare_finalize_payload(
                                known_server_assets=known_server_assets,
                            )
                        )
                        client_requests = self.browser_tracer.get_client_requests()

                    setup_dependents = {
                        sid: sorted(deps)
                        for sid, deps in self._session_setup_dependents.items()
                        if deps
                    }

                    mutator_by_id = {
                        t["id"]: t["mutatorEdges"]
                        for t in self._recorded_tests
                        if "mutatorEdges" in t
                    }
                    finalize_res = finalize_e2e_via_cli(
                        self.git_root,
                        browser_buckets=browser_buckets,
                        url_to_rel=url_to_rel,
                        setup_spans=self._session_setup_spans,
                        setup_dependents=setup_dependents,
                        spans_dir=self._collector_dir,
                        tests=self._recorded_tests,
                        client_requests=client_requests,
                        token_map=self._token_meta,
                    )
                    if isinstance(finalize_res.get("jsFileHashes"), dict):
                        js_file_hashes.update(finalize_res["jsFileHashes"])
                    if isinstance(finalize_res.get("promotedJsFiles"), list):
                        promoted_js_files.update(finalize_res["promotedJsFiles"])
                    merged_tests = finalize_res.get("tests")
                    if isinstance(merged_tests, list):
                        for mt in merged_tests:
                            if mt["id"] in mutator_by_id:
                                mt["mutatorEdges"] = mutator_by_id[mt["id"]]
                            if promoted_js_files:
                                mod_set = set(mt.get("modules") or ())
                                mt["assets"] = [
                                    a
                                    for a in mt.get("assets", ())
                                    if not (a in promoted_js_files and a in mod_set)
                                ]
                            mt["envKeys"] = [
                                k for k in mt.get("envKeys", ()) if not str(k).startswith("SFCI_TRACE_")
                            ]
                        self._recorded_tests = merged_tests
                        self._ref_sources = {
                            m
                            for t in self._recorded_tests
                            for m in (
                                *t.get("modules", ()),
                                *(fn.rsplit("::", 1)[0] for fn in t.get("functions", ())),
                            )
                        }
                        self._ref_assets = {a for t in self._recorded_tests for a in t.get("assets", ())}
                        self._ref_dirs = {d for t in self._recorded_tests for d in t.get("dirReads", ())}
                        self._ref_env = {e for t in self._recorded_tests for e in t.get("envKeys", ())}

                graph = self.tracer.build_graph(
                    recorded_tests=self._recorded_tests,
                    referenced_sources=self._ref_sources,
                    referenced_assets=self._ref_assets,
                    referenced_dirs=self._ref_dirs,
                    referenced_env=self._ref_env,
                    referenced_test_files=self._ref_test_files,
                )
                polyglot_mods = sorted(
                    m for m in self._ref_sources if m.endswith(POLYGLOT_JS_EXTS)
                )
                if polyglot_mods:
                    missing = [m for m in polyglot_mods if m not in js_file_hashes]
                    if missing:
                        js_file_hashes.update(hash_polyglot_files(self.git_root, missing))
                    for rel, fh_val in js_file_hashes.items():
                        graph["fileHashes"][rel] = fh_val
                if promoted_js_files:
                    still_assets = {a for t in graph.get("tests", ()) for a in t.get("assets", ())}
                    for rel in promoted_js_files:
                        if rel not in still_assets:
                            graph["assetHashes"].pop(rel, None)
                if e2e_active:
                    graph["meta"]["e2eMode"] = True
                    if self._collector_dir is not None and not self._owns_collector_dir:
                        strace_markers["traceCollectorDir"] = str(self._collector_dir)
                    nonce = os.environ.get("SFCI_TRACE_NONCE")
                    if nonce:
                        strace_markers["traceNonce"] = nonce
                    if self.browser_tracer is not None:
                        exempt = sorted(self.browser_tracer.get_exempt_driver_addrs())
                        if exempt:
                            strace_markers["exemptDriverAddrs"] = [[h, p] for h, p in exempt]
                    cli_pids = get_spawned_cli_pids()
                    if cli_pids:
                        strace_markers["sfciCliPids"] = cli_pids
                marker_map_path = os.environ.get("SFCI_STRACE_MARKER_MAP")
                if marker_map_path:
                    Path(marker_map_path).write_text(
                        json.dumps(_scrub_marker_test_ids(strace_markers)), encoding="utf-8"
                    )
                safe_write_graph_json(self.record_path, graph)
        finally:
            self._teardown_e2e_recording()
            self._uninstall_getfixturevalue_hook()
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
    incremental_ids = config.getoption("--sfci-incremental-select", default=None)
    collect_out = config.getoption("--sfci-collect-out", default=None)
    e2e_mode = config.getoption("--sfci-e2e", default=None)
    if raw_args is not None:
        record_path = record_path or _parse_arg_value(raw_args, "--sfci-record")
        select_path = select_path or _parse_arg_value(raw_args, "--sfci-select")
        stats_out = stats_out or _parse_arg_value(raw_args, "--sfci-stats-out")
        incremental_ids = incremental_ids or _parse_arg_value(raw_args, "--sfci-incremental-select")
        collect_out = collect_out or _parse_arg_value(raw_args, "--sfci-collect-out")
        e2e_mode = e2e_mode or _parse_arg_value(raw_args, "--sfci-e2e")
        raw_canary = _parse_arg_value(raw_args, "--sfci-canary-rate")
        if raw_canary is not None:
            try:
                canary_rate = float(raw_canary)
            except ValueError:
                pass
    if record_path or select_path or collect_out:
        env_scope = os.environ.get("SFCI_SCOPE_ROOT")
        scope_root = Path(env_scope).resolve() if env_scope else Path(str(config.rootpath))
        _, is_xdist_controller, xdist_worker_id = _detect_xdist_role(config)
        if raw_args is not None and not xdist_worker_id and not is_xdist_controller:
            n_val = _parse_arg_value(raw_args, "-n") or _parse_arg_value(raw_args, "--numprocesses")
            has_short_n = any(
                a.startswith("-n") and len(a) > 2 and not a.startswith("--") and a != "-n0"
                for a in raw_args
            )
            if n_val not in (None, "0", "") or has_short_n:
                is_xdist_controller = True
        plugin = SfciPytestPlugin(
            scope_root,
            record_path,
            select_path,
            canary_rate=float(canary_rate),
            stats_out=stats_out,
            xdist_worker_id=xdist_worker_id,
            is_xdist_controller=is_xdist_controller,
            incremental_ids_path=incremental_ids,
            collect_out=collect_out,
            e2e_mode=e2e_mode,
        )
        config.pluginmanager.register(plugin, name="sfci_plugin")


@pytest.hookimpl(tryfirst=True)
def pytest_load_initial_conftests(early_config: Any, parser: Any, args: Any) -> None:
    """Install tracer BEFORE any conftest.py files are imported or executed."""
    _register_plugin_once(early_config, list(args) if args is not None else None)


def pytest_configure(config: Any) -> None:
    _register_plugin_once(config)
