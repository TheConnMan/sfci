"""Tests for strace_tracer signal-ownership reconciliation and strict secret-env provenance."""
from __future__ import annotations

import importlib.util
import json
import sys
import types
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "src" / "adapters" / "python"))

from sfci_py.pytest_sfci import SfciPytestPlugin, _scrubbed_id_map
from sfci_py.runner import (
    IGNORED_ENV_KEYS,
    RUNTIME_ENV_KEYS,
    PythonTracer,
    SecretEnvProvenance,
    _new_dep_frame,
    is_secret_env_key,
    merge_frame_into,
    parse_hmac_tracked_env_keys,
    scrub_secret_values_in_graph,
)
from sfci_py.strace_tracer import (
    _merge_io_into_test,
    load_complete_server_pids,
    load_verified_server_pids,
    parse_strace_per_scope,
    reconcile_loopback_sockets,
)


class TestStraceSignalOwnership:
    def _build_child_server_log(self, repo_root: Path) -> str:
        app_py = repo_root / "app.py"
        data_json = repo_root / "data.json"
        return "\n".join(
            [
                # Test 1 starts child server PID 200
                '[pid 100] lstat("/__sfci_scope_push__/test:1", 0x1) = -1 ENOENT',
                '[pid 100] clone(child_stack=NULL, flags=SIGCHLD) = 200',
                '[pid 200] execve("/usr/bin/python3", ["python3", "app.py"], 0x1) = 0',
                f'[pid 200] openat(AT_FDCWD, "{app_py}", O_RDONLY) = 3<{app_py}>',
                f'[pid 200] openat(AT_FDCWD, "{data_json}", O_RDONLY) = 4<{data_json}>',
                '[pid 100] lstat("/__sfci_scope_pop__/test:1", 0x1) = -1 ENOENT',
                # Test 2 runs while child server PID 200 is still alive and opens a second .py file
                '[pid 100] lstat("/__sfci_scope_push__/test:2", 0x1) = -1 ENOENT',
                f'[pid 200] openat(AT_FDCWD, "{repo_root / "later.py"}", O_RDONLY) = 5',
                '[pid 100] lstat("/__sfci_scope_pop__/test:2", 0x1) = -1 ENOENT',
            ]
        )

    def test_verified_server_pid_releases_exec_seal_and_py_smear_only_on_matching_nonce(
        self, tmp_path: Path
    ) -> None:
        (tmp_path / "app.py").write_text("x = 1\n", encoding="utf-8")
        (tmp_path / "later.py").write_text("y = 2\n", encoding="utf-8")
        (tmp_path / "data.json").write_text("{}\n", encoding="utf-8")
        log_text = self._build_child_server_log(tmp_path)

        # 1. Without verified PID: exec seal (execs=True) and .py smearing stay active
        unverified = parse_strace_per_scope(log_text, tmp_path)
        assert unverified["test:1"]["execs"] is True
        assert "app.py" in unverified["test:1"]["assets"]
        assert "data.json" in unverified["test:1"]["assets"]
        assert "app.py" in unverified["test:2"]["assets"]

        # 2. Wrong nonce or truncated NDJSON does NOT verify PID 200
        cdir = tmp_path / "traces"
        cdir.mkdir()
        (cdir / "200.ndjson").write_text(
            json.dumps({"kind": "server_boot", "serverId": "py-200", "pid": 200, "nonce": "wrong"}) + "\n",
            encoding="utf-8",
        )
        assert load_verified_server_pids(cdir, "expected-nonce") == set()

        # Truncated file (no trailing newline) -> rejected
        (cdir / "200.ndjson").write_text(
            json.dumps({"kind": "server_boot", "serverId": "py-200", "pid": 200, "nonce": "expected-nonce"}),
            encoding="utf-8",
        )
        assert load_verified_server_pids(cdir, "expected-nonce") == set()

        # Cross-PID spoofing (999.ndjson claiming pid=200) -> rejected
        (cdir / "200.ndjson").unlink()
        (cdir / "999.ndjson").write_text(
            json.dumps({"kind": "server_boot", "serverId": "py-200", "pid": 200, "nonce": "expected-nonce"}) + "\n",
            encoding="utf-8",
        )
        assert load_verified_server_pids(cdir, "expected-nonce") == set()
        (cdir / "999.ndjson").unlink()

        # 3. Matching PID + nonce (boot only) releases exec seal, but NOT .py until per-request completeness!
        (cdir / "200.ndjson").write_text(
            json.dumps({"kind": "server_boot", "serverId": "py-200", "pid": 200, "nonce": "expected-nonce"}) + "\n",
            encoding="utf-8",
        )
        verified_pids = load_verified_server_pids(cdir, "expected-nonce")
        assert verified_pids == {"200"}
        # Finding #15: boot-only without completed requests must NOT suppress .py
        assert load_complete_server_pids(cdir, "expected-nonce") == set()
        boot_only = parse_strace_per_scope(log_text, tmp_path, verified_server_pids=verified_pids)
        assert boot_only["test:1"]["execs"] is False
        assert "app.py" in boot_only["test:1"]["assets"]
        assert "later.py" in boot_only["test:2"]["assets"]

        # Incomplete request (completed=False) must NOT suppress .py
        with open(cdir / "200.ndjson", "a", encoding="utf-8") as fh:
            fh.write(
                json.dumps({"kind": "server_request", "serverId": "py-200", "reqId": "r1", "completed": False}) + "\n"
            )
        assert load_complete_server_pids(cdir, "expected-nonce") == set()

        # Verified boot + all requests completed=True -> suppresses .py smearing while keeping data.json backstop!
        (cdir / "200.ndjson").write_text(
            json.dumps({"kind": "server_boot", "serverId": "py-200", "pid": 200, "nonce": "expected-nonce"})
            + "\n"
            + json.dumps({"kind": "server_request", "serverId": "py-200", "reqId": "r1", "completed": True})
            + "\n",
            encoding="utf-8",
        )
        complete_pids = load_complete_server_pids(cdir, "expected-nonce")
        assert complete_pids == {"200"}

        verified = parse_strace_per_scope(
            log_text,
            tmp_path,
            verified_server_pids=verified_pids,
            complete_server_pids=complete_pids,
        )
        assert verified["test:1"]["execs"] is False
        assert "app.py" not in verified["test:1"]["assets"]
        assert "data.json" in verified["test:1"]["assets"]
        assert "app.py" not in verified["test:2"]["assets"]
        assert "later.py" not in verified["test:2"]["assets"]

    def test_uninstrumented_descendant_of_verified_server_retains_taint(self, tmp_path: Path) -> None:
        """Finding #2: uninstrumented child PID 777 spawned by verified server PID 200 keeps execs & .py."""
        (tmp_path / "gen.py").write_text("x = 1\n", encoding="utf-8")
        log_text = "\n".join(
            [
                '[pid 100] lstat("/__sfci_scope_push__/test:1", 0x1) = -1 ENOENT',
                '[pid 100] clone(child_stack=NULL, flags=SIGCHLD) = 200',
                '[pid 200] execve("/usr/bin/python3", ["python3", "srv.py"], 0x1) = 0',
                '[pid 200] clone(child_stack=NULL, flags=SIGCHLD) = 777',
                '[pid 777] execve("/usr/bin/python3", ["python3", "-S", "gen.py"], 0x1) = 0',
                f'[pid 777] openat(AT_FDCWD, "{tmp_path / "gen.py"}", O_RDONLY) = 3',
                '[pid 100] lstat("/__sfci_scope_pop__/test:1", 0x1) = -1 ENOENT',
            ]
        )
        res = parse_strace_per_scope(
            log_text,
            tmp_path,
            verified_server_pids={"200"},
            complete_server_pids={"200"},
        )
        assert res["test:1"]["execs"] is True
        assert "gen.py" in res["test:1"]["assets"]

    def test_exempt_driver_addrs_only_exempts_exact_playwright_addr(self, tmp_path: Path) -> None:
        log_text = "\n".join(
            [
                '[pid 100] lstat("/__sfci_scope_push__/test:1", 0x1) = -1 ENOENT',
                '[pid 100] connect(5, {sa_family=AF_INET, sin_port=htons(9222), sin_addr=inet_addr("127.0.0.1")}, 16) = 0',
                '[pid 100] lstat("/__sfci_scope_pop__/test:1", 0x1) = -1 ENOENT',
                '[pid 100] lstat("/__sfci_scope_push__/test:2", 0x1) = -1 ENOENT',
                '[pid 100] connect(6, {sa_family=AF_INET, sin_port=htons(9999), sin_addr=inet_addr("127.0.0.1")}, 16) = 0',
                '[pid 100] lstat("/__sfci_scope_pop__/test:2", 0x1) = -1 ENOENT',
            ]
        )
        res = parse_strace_per_scope(
            log_text,
            tmp_path,
            exempt_driver_addrs={("127.0.0.1", 9222)},
        )
        assert res["test:1"]["unskippable"] is False
        assert res["test:2"]["unskippable"] is True

    def test_deferred_loopback_db_socket_reconciliation(self, tmp_path: Path) -> None:
        log_text = "\n".join(
            [
                '[pid 100] lstat("/__sfci_scope_push__/test:1", 0x1) = -1 ENOENT',
                '[pid 100] connect(5, {sa_family=AF_INET, sin_port=htons(5432), sin_addr=inet_addr("127.0.0.1")}, 16) = 0',
                '[pid 100] lstat("/__sfci_scope_pop__/test:1", 0x1) = -1 ENOENT',
                '[pid 100] lstat("/__sfci_scope_push__/test:2", 0x1) = -1 ENOENT',
                '[pid 100] connect(6, {sa_family=AF_INET, sin_port=htons(443), sin_addr=inet_addr("93.184.216.34")}, 16) = 0',
                '[pid 100] lstat("/__sfci_scope_pop__/test:2", 0x1) = -1 ENOENT',
            ]
        )
        res = parse_strace_per_scope(log_text, tmp_path, defer_loopback_sockets=True)
        # Non-loopback external socket ALWAYS taints immediately
        assert res["test:2"]["unskippable"] is True
        # Loopback DB connect is deferred
        assert res["test:1"]["unskippable"] is False
        deferred = res["test:1"]["deferredLoopbackConnects"]
        assert deferred == [("100", "127.0.0.1", 5432)]

        cdir = tmp_path / "traces"
        cdir.mkdir()
        # No hooked DB spans -> NOT covered (fails open)
        ok_none, evs_none = reconcile_loopback_sockets(deferred, cdir)
        assert ok_none is False
        assert len(evs_none) == 1 and evs_none[0]["hookedDbDriver"] is False

        # 100% hooked DB spans -> covered (released!)
        (cdir / "100.ndjson").write_text(
            json.dumps(
                {
                    "kind": "socket_event",
                    "host": "127.0.0.1",
                    "port": 5432,
                    "hookedDbDriver": True,
                    "dbInstanceId": "pg:127.0.0.1:5432/app",
                }
            )
            + "\n",
            encoding="utf-8",
        )
        ok_hooked, evs_hooked = reconcile_loopback_sockets(deferred, cdir)
        assert ok_hooked is True
        assert evs_hooked == []

        # Even ONE unhooked raw socket to the same port -> fails open!
        with open(cdir / "100.ndjson", "a", encoding="utf-8") as fh:
            fh.write(
                json.dumps({"kind": "socket_event", "host": "127.0.0.1", "port": 5432, "hookedDbDriver": False})
                + "\n"
            )
        ok_mixed, _ = reconcile_loopback_sockets(deferred, cdir)
        assert ok_mixed is False

        # Truncated trace file (no trailing newline) -> fails open!
        (cdir / "100.ndjson").write_text(
            json.dumps({"kind": "socket_event", "host": "127.0.0.1", "port": 5432, "hookedDbDriver": True}),
            encoding="utf-8",
        )
        ok_trunc, _ = reconcile_loopback_sockets(deferred, cdir)
        assert ok_trunc is False

        # Findings #11 & #16: per-PID matching and connection multiplicity preserved!
        # PID 900 raw connect + PID 5 hooked span -> must NOT cover PID 900
        (cdir / "100.ndjson").unlink()
        (cdir / "5.ndjson").write_text(
            json.dumps({"kind": "socket_event", "pid": 5, "host": "127.0.0.1", "port": 5432, "hookedDbDriver": True})
            + "\n",
            encoding="utf-8",
        )
        ok_wrong_pid, _ = reconcile_loopback_sockets([("900", "127.0.0.1", 5432)], cdir)
        assert ok_wrong_pid is False

        # Two connects from PID 5 (1 hooked + 1 raw) -> multiplicity=2, NOT covered by 1 hooked event
        dup_log = "\n".join(
            [
                '[pid 5] lstat("/__sfci_scope_push__/test:1", 0x1) = -1 ENOENT',
                '[pid 5] connect(5, {sa_family=AF_INET, sin_port=htons(5432), sin_addr=inet_addr("127.0.0.1")}, 16) = 0',
                '[pid 5] connect(6, {sa_family=AF_INET, sin_port=htons(5432), sin_addr=inet_addr("127.0.0.1")}, 16) = 0',
                '[pid 5] lstat("/__sfci_scope_pop__/test:1", 0x1) = -1 ENOENT',
            ]
        )
        dup_res = parse_strace_per_scope(dup_log, tmp_path, defer_loopback_sockets=True)
        assert len(dup_res["test:1"]["deferredLoopbackConnects"]) == 2
        ok_dup, _ = reconcile_loopback_sockets(dup_res["test:1"]["deferredLoopbackConnects"], cdir)
        assert ok_dup is False

        # Acceptance fix: ONE raw connect from PID 900 to 127.0.0.1:5432 MUST block release
        # for hooked caller PID 5 on that same endpoint (endpoint-wide taint)!
        ok_mixed_pids, unhooked_mixed = reconcile_loopback_sockets(
            [("5", "127.0.0.1", 5432), ("900", "127.0.0.1", 5432)],
            cdir,
        )
        assert ok_mixed_pids is False
        assert {e["pid"] for e in unhooked_mixed} == {5, 900}

    def test_verified_server_exempts_sfci_self_paths_but_taints_external_reads(self, tmp_path: Path) -> None:
        """Verified server children must not self-taint on sfci config/collector paths, yet still taint external inputs."""
        repo = tmp_path / "repo"
        repo.mkdir()
        cdir = tmp_path / "collector"
        cdir.mkdir()
        sfci_src = REPO_ROOT / "src"
        secret_patterns = sfci_src / "domain" / "secret-patterns.json"
        ambient_noise = sfci_src / "adapters" / "shared" / "ambient-env-noise.json"
        own_ndjson = cdir / "200.ndjson"
        ext_file = tmp_path / "outside-secret.cfg"
        ext_file.write_text("x=1\n", encoding="utf-8")

        clean_log = "\n".join(
            [
                '[pid 100] lstat("/__sfci_scope_push__/test:1", 0x1) = -1 ENOENT',
                '[pid 100] clone(child_stack=NULL, flags=SIGCHLD) = 200',
                '[pid 200] execve("/usr/bin/python3", ["python3", "srv.py"], 0x1) = 0',
                f'[pid 200] openat(AT_FDCWD, "{secret_patterns}", O_RDONLY) = 3',
                f'[pid 200] openat(AT_FDCWD, "{ambient_noise}", O_RDONLY) = 4',
                f'[pid 200] newfstatat(AT_FDCWD, "{cdir}", {{st_mode=S_IFDIR|0755}}, 0) = 0',
                f'[pid 200] newfstatat(AT_FDCWD, "{own_ndjson}", 0x1, AT_SYMLINK_NOFOLLOW) = -1 ENOENT',
                '[pid 200] newfstatat(AT_FDCWD, "/etc/python3.12", {st_mode=S_IFDIR|0755}, AT_SYMLINK_NOFOLLOW) = 0',
                '[pid 100] lstat("/__sfci_scope_pop__/test:1", 0x1) = -1 ENOENT',
            ]
        )
        res_clean = parse_strace_per_scope(
            clean_log,
            repo,
            verified_server_pids={"200"},
            complete_server_pids={"200"},
            trace_collector_dir=cdir,
        )
        assert res_clean["test:1"]["unskippable"] is False
        assert res_clean["test:1"]["execs"] is False

        # An unverified child touching collector paths MUST still taint!
        res_unverified = parse_strace_per_scope(clean_log, repo, trace_collector_dir=cdir)
        assert res_unverified["test:1"]["unskippable"] is True

        # A verified child reading a genuine external file MUST still taint!
        ext_log = "\n".join(
            [
                '[pid 100] lstat("/__sfci_scope_push__/test:1", 0x1) = -1 ENOENT',
                '[pid 100] clone(child_stack=NULL, flags=SIGCHLD) = 200',
                '[pid 200] execve("/usr/bin/python3", ["python3", "srv.py"], 0x1) = 0',
                f'[pid 200] openat(AT_FDCWD, "{ext_file}", O_RDONLY) = 5',
                '[pid 100] lstat("/__sfci_scope_pop__/test:1", 0x1) = -1 ENOENT',
            ]
        )
        res_ext = parse_strace_per_scope(
            ext_log,
            repo,
            verified_server_pids={"200"},
            complete_server_pids={"200"},
            trace_collector_dir=cdir,
        )
        assert res_ext["test:1"]["unskippable"] is True


class TestStrictSecretEnvProvenance:
    def test_ambient_synthesized_containment_and_hmac_opt_in(self) -> None:
        prov = SecretEnvProvenance(
            ambient_env={
                "PROD_API_TOKEN": "super-secret-prod-999",
                "SFCI_HMAC_KEY": "k" * 32,
                "HOME": "/home/runner",
            }
        )

        # 1. Unknown provenance (ambient secret, never synthesized by tracked repo file) -> fail open
        assert prov.classify_secret_read("PROD_API_TOKEN", "super-secret-prod-999", hmac_key="", tracked_keys=set()) == "unskippable"

        # 2. Synthesized in tracked repo file with novel value -> exempt!
        prov.record_write("TEST_API_TOKEN", "synthetic-fixture-value-abc", from_tracked_repo_file=True)
        assert prov.classify_secret_read("TEST_API_TOKEN", "synthetic-fixture-value-abc", hmac_key="", tracked_keys=set()) == "exempt"

        # 3. Synthesized value EQUALS an ambient secret -> NEVER exempt!
        prov.record_write("TEST_API_TOKEN", "super-secret-prod-999", from_tracked_repo_file=True)
        assert prov.classify_secret_read("TEST_API_TOKEN", "super-secret-prod-999", hmac_key="", tracked_keys=set()) == "unskippable"

        # 4. Synthesized value CONTAINS an ambient secret -> NEVER exempt!
        prov.record_write("TEST_API_TOKEN", "prefix-super-secret-prod-999-suffix", from_tracked_repo_file=True)
        assert prov.classify_secret_read("TEST_API_TOKEN", "prefix-super-secret-prod-999-suffix", hmac_key="", tracked_keys=set()) == "unskippable"

        # 5. Written by non-repo code (unknown provenance) -> NEVER exempt!
        prov.record_write("TEST_API_TOKEN", "brand-new-val", from_tracked_repo_file=False)
        assert prov.classify_secret_read("TEST_API_TOKEN", "brand-new-val", hmac_key="", tracked_keys=set()) == "unskippable"

        # Finding #13: Short non-secret equality & short secret containment NEVER exempt,
        # while OS/harness noise (SHLVL=1, PYTHONDONTWRITEBYTECODE=1) does NOT block synthesized secrets!
        prov_short = SecretEnvProvenance(
            ambient_env={"PIN_SRC": "12345", "S_TOKEN": "abc", "SHLVL": "1", "PYTHONDONTWRITEBYTECODE": "1"}
        )
        prov_short.record_write("API_TOKEN", "12345", from_tracked_repo_file=True)
        assert prov_short.classify_secret_read("API_TOKEN", "12345", hmac_key="", tracked_keys=set()) == "unskippable"
        prov_short.record_write("API_TOKEN", "zabcz", from_tracked_repo_file=True)
        assert prov_short.classify_secret_read("API_TOKEN", "zabcz", hmac_key="", tracked_keys=set()) == "unskippable"
        prov_short.record_write("API_TOKEN", "synth-token-1", from_tracked_repo_file=True)
        assert prov_short.classify_secret_read("API_TOKEN", "synth-token-1", hmac_key="", tracked_keys=set()) == "exempt"

        # 6. Opt-in hmac-tracked-env-keys: requires >= 32-byte SFCI_HMAC_KEY
        assert prov.classify_secret_read("PROD_API_TOKEN", "super-secret-prod-999", hmac_key="short-key", tracked_keys={"PROD_API_TOKEN"}) == "unskippable"
        assert prov.classify_secret_read("PROD_API_TOKEN", "super-secret-prod-999", hmac_key="k" * 32, tracked_keys={"PROD_API_TOKEN"}) == "hmac_tracked"

        assert parse_hmac_tracked_env_keys("API_KEY, DB_PASSWORD") == {"API_KEY", "DB_PASSWORD"}
        assert parse_hmac_tracked_env_keys('["JWT_SECRET", "SIGNING_KEY"]') == {"JWT_SECRET", "SIGNING_KEY"}

    def test_runner_build_graph_hmac_tracked_secret_never_leaks_plaintext(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from sfci_py.runner import PythonTracer, find_leaked_secret_in_json

        secret_val = "live-secret-token-xyz-987654"
        hmac_key = "a" * 32
        monkeypatch.setenv("SFCI_HMAC_KEY", hmac_key)
        monkeypatch.delenv("SFCI_HMAC_TRACKED_ENV_KEYS", raising=False)
        monkeypatch.setenv("SFCI_INPUT_HMAC_TRACKED_ENV_KEYS", "APP_API_TOKEN")
        monkeypatch.setenv("APP_API_TOKEN", secret_val)

        tracer = PythonTracer(tmp_path, git_root=tmp_path)
        graph = tracer.build_graph(
            recorded_tests=[
                {
                    "id": "tests/t.py::test_a",
                    "file": "tests/t.py",
                    "name": "test_a",
                    "durationMs": 5,
                    "modules": [],
                    "functions": [],
                    "assets": [],
                    "envKeys": ["APP_API_TOKEN"],
                    "dirReads": [],
                    "unskippable": False,
                }
            ],
            referenced_sources=set(),
            referenced_assets=set(),
            referenced_dirs=set(),
            referenced_env={"APP_API_TOKEN"},
            referenced_test_files=set(),
        )
        assert "APP_API_TOKEN" in graph["envSnapshot"]
        digest = graph["envSnapshot"]["APP_API_TOKEN"]
        assert isinstance(digest, str) and len(digest) == 32 and digest != secret_val
        serialized = json.dumps(graph)
        assert secret_val not in serialized
        assert hmac_key not in serialized
        assert find_leaked_secret_in_json(serialized) is None


class TestAmbientNoiseAlignment:
    def test_only_ephemeral_github_file_command_keys_ignored(self, tmp_path: Path) -> None:
        ephemeral_gh_keys = {
            "GITHUB_ARTIFACTS",
            "GITHUB_ARTIFACTS_LIST",
            "GITHUB_OUTPUT",
            "GITHUB_ENV",
            "GITHUB_PATH",
            "GITHUB_STATE",
            "GITHUB_STEP_SUMMARY",
        }
        for key in ephemeral_gh_keys:
            assert key in IGNORED_ENV_KEYS, key

        # Repo-facing CI metadata, runtime keys, and secret keys must NEVER be ignored.
        for must_track in (
            "GITHUB_BASE_REF",
            "GITHUB_REF",
            "GITHUB_REF_NAME",
            "GITHUB_EVENT_NAME",
            "GITHUB_ACTIONS",
            "ImageOS",
            "GITHUB_TOKEN",
            "HOME",
        ):
            assert must_track not in IGNORED_ENV_KEYS, must_track

        tracer = PythonTracer(tmp_path, git_root=tmp_path)
        tracer._active = True
        tracer.reset_current()
        for key in ephemeral_gh_keys:
            tracer._record_env_key(key, f"/tmp/{key.lower()}")
        assert tracer._current_env == set()
        assert tracer._current_unskippable is False

        tracer._record_env_key("GITHUB_BASE_REF", "main")
        assert "GITHUB_BASE_REF" in tracer._current_env
        assert tracer._current_unskippable is False


class TestSecretEnvReasonPropagation:
    def test_first_specific_reason_wins_and_merges(self, tmp_path: Path) -> None:
        tracer = PythonTracer(tmp_path, git_root=tmp_path)
        tracer.reset_current()
        frame = tracer.push_dep_frame()
        tracer._mark_unskippable("secret-env")
        snap = tracer.snapshot_current()
        assert snap["unskippable"] is True
        assert snap["unskippable_reason"] == "secret-env"
        assert frame["unskippable_reason"] == "secret-env"
        tracer._mark_unskippable("external-socket")
        assert tracer.snapshot_current()["unskippable_reason"] == "secret-env"

        dst = _new_dep_frame()
        dst["unskippable"] = True
        dst["unskippable_reason"] = "full-env"
        merge_frame_into(dst, frame)
        assert dst["unskippable_reason"] == "full-env"
        fresh = _new_dep_frame()
        merge_frame_into(fresh, frame)
        assert fresh["unskippable_reason"] == "secret-env"

    def _load_helper(self, tmp_path: Path):
        helper = tmp_path / "secret_helper.py"
        helper.write_text(
            "def read_it(tracer):\n    tracer._record_env_key('MY_API_TOKEN', 'ambient-live-value')\n",
            encoding="utf-8",
        )
        spec = importlib.util.spec_from_file_location("sfci_test_secret_helper", helper)
        assert spec is not None and spec.loader is not None
        mod = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = mod
        spec.loader.exec_module(mod)
        return mod

    def test_repo_secret_read_marks_secret_env_reason(self, tmp_path: Path) -> None:
        helper = self._load_helper(tmp_path)
        tracer = PythonTracer(tmp_path, git_root=tmp_path)
        tracer._active = True
        tracer.reset_current()
        tracer.push_dep_frame()
        helper.read_it(tracer)
        snap = tracer.snapshot_current()
        assert snap["unskippable"] is True
        assert snap["unskippable_reason"] == "secret-env"
        assert "MY_API_TOKEN" not in snap["env"]

    def test_hmac_tracked_secret_read_records_env_without_taint(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("SFCI_HMAC_KEY", "k" * 32)
        monkeypatch.setenv("SFCI_HMAC_TRACKED_ENV_KEYS", "MY_API_TOKEN")
        monkeypatch.delenv("SFCI_INPUT_HMAC_TRACKED_ENV_KEYS", raising=False)
        helper = self._load_helper(tmp_path)
        tracer = PythonTracer(tmp_path, git_root=tmp_path)
        tracer._active = True
        tracer.reset_current()
        helper.read_it(tracer)
        snap = tracer.snapshot_current()
        assert snap["unskippable"] is False
        assert "MY_API_TOKEN" in snap["env"]


class TestVerifiedCompleteNoSmear:
    def _served_log(self, repo_root: Path) -> str:
        def p(rel: str) -> str:
            return str(repo_root / rel)

        return "\n".join(
            [
                '[pid 100] lstat("/__sfci_scope_push__/test:1", 0x1) = -1 ENOENT',
                '[pid 100] clone(child_stack=NULL, flags=SIGCHLD) = 200',
                '[pid 200] execve("/usr/bin/python3", ["python3", "app.py"], 0x1) = 0',
                f'[pid 200] openat(AT_FDCWD, "{p("app.py")}", O_RDONLY) = 3',
                f'[pid 200] openat(AT_FDCWD, "{p("static/features.js")}", O_RDONLY) = 4',
                f'[pid 200] openat(AT_FDCWD, "{p("templates/card.html")}", O_RDONLY) = 5',
                f'[pid 200] openat(AT_FDCWD, "{p("data.json")}", O_RDONLY) = 6',
                '[pid 100] lstat("/__sfci_scope_pop__/test:1", 0x1) = -1 ENOENT',
                '[pid 100] lstat("/__sfci_scope_push__/test:2", 0x1) = -1 ENOENT',
                f'[pid 200] openat(AT_FDCWD, "{p("static/other.txt")}", O_RDONLY) = 7',
                '[pid 100] lstat("/__sfci_scope_pop__/test:2", 0x1) = -1 ENOENT',
            ]
        )

    def test_complete_server_served_assets_stay_with_serving_test(self, tmp_path: Path) -> None:
        (tmp_path / "app.py").write_text("x = 1\n", encoding="utf-8")
        (tmp_path / "static").mkdir()
        (tmp_path / "static" / "features.js").write_text("export const v = 1;\n", encoding="utf-8")
        (tmp_path / "static" / "other.txt").write_text("other\n", encoding="utf-8")
        (tmp_path / "templates").mkdir()
        (tmp_path / "templates" / "card.html").write_text("<p>card</p>", encoding="utf-8")
        (tmp_path / "data.json").write_text("{}\n", encoding="utf-8")
        log_text = self._served_log(tmp_path)

        complete = parse_strace_per_scope(
            log_text,
            tmp_path,
            verified_server_pids={"200"},
            complete_server_pids={"200"},
        )
        for served in ("static/features.js", "templates/card.html", "data.json"):
            assert served in complete["test:1"]["assets"], served
            assert served not in complete["test:2"]["assets"], served
        assert "static/other.txt" in complete["test:2"]["assets"]
        assert "app.py" not in complete["test:1"]["assets"]

        unverified = parse_strace_per_scope(log_text, tmp_path)
        assert "static/features.js" in unverified["test:2"]["assets"]
        assert "app.py" in unverified["test:2"]["assets"]

    def test_complete_server_preserves_dir_reads_taint_and_execs_backstop(self, tmp_path: Path) -> None:
        (tmp_path / "static").mkdir()
        (tmp_path / "static" / "app.js").write_text("export const x = 1;\n", encoding="utf-8")
        (tmp_path / "migrations").mkdir()
        ext_file = tmp_path.parent / f"ext-{tmp_path.name}.cfg"
        ext_file.write_text("k=v\n", encoding="utf-8")
        try:
            log_text = "\n".join(
                [
                    '[pid 100] lstat("/__sfci_scope_push__/test:1", 0x1) = -1 ENOENT',
                    '[pid 100] clone(child_stack=NULL, flags=SIGCHLD) = 200',
                    '[pid 200] execve("/usr/bin/python3", ["python3", "app.py"], 0x1) = 0',
                    f'[pid 200] openat(AT_FDCWD, "{tmp_path / "static" / "app.js"}", O_RDONLY) = 4',
                    f'[pid 200] openat(AT_FDCWD, "{tmp_path / "migrations"}", O_RDONLY|O_DIRECTORY) = 5',
                    '[pid 200] getdents64(5, 0x1, 32768) = 48',
                    f'[pid 200] openat(AT_FDCWD, "{ext_file}", O_RDONLY) = 6',
                    '[pid 200] connect(7, {sa_family=AF_INET, sin_port=htons(5432), sin_addr=inet_addr("127.0.0.1")}, 16) = 0',
                    '[pid 100] lstat("/__sfci_scope_pop__/test:1", 0x1) = -1 ENOENT',
                    '[pid 100] lstat("/__sfci_scope_push__/test:2", 0x1) = -1 ENOENT',
                    '[pid 100] lstat("/__sfci_scope_pop__/test:2", 0x1) = -1 ENOENT',
                ]
            )
            res = parse_strace_per_scope(
                log_text,
                tmp_path,
                complete_server_pids={"200"},
                defer_loopback_sockets=True,
            )
            # Served asset stays with test:1 and does not smear into test:2.
            assert "static/app.js" in res["test:1"]["assets"]
            assert "static/app.js" not in res["test:2"]["assets"]
            # Non-asset backstop signals (dirReads, unskippable, execs, deferred loopback)
            # MUST still carry into test:2 via _LongLivedChildren.
            assert "migrations" in res["test:2"]["dirReads"]
            assert res["test:2"]["unskippable"] is True
            assert res["test:2"]["execs"] is True
            assert ("200", "127.0.0.1", 5432) in res["test:2"]["deferredLoopbackConnects"]
        finally:
            ext_file.unlink(missing_ok=True)

    def test_complete_server_per_request_getsockname_does_not_link_later_tests(
        self, tmp_path: Path
    ) -> None:
        (tmp_path / "static").mkdir()
        (tmp_path / "static" / "app.js").write_text("export const x = 1;\n", encoding="utf-8")
        log_text = "\n".join(
            [
                '[pid 100] lstat("/__sfci_scope_push__/fix:server", 0x1) = -1 ENOENT',
                '[pid 100] clone(child_stack=NULL, flags=SIGCHLD) = 200',
                '[pid 200] execve("/usr/bin/python3", ["python3", "app.py"], 0x1) = 0',
                '[pid 200] bind(3, {sa_family=AF_INET, sin_port=htons(8080), sin_addr=inet_addr("127.0.0.1")}, 16) = 0',
                '[pid 100] lstat("/__sfci_scope_pop__/fix:server", 0x1) = -1 ENOENT',
                '[pid 100] lstat("/__sfci_scope_push__/test:1", 0x1) = -1 ENOENT',
                '[pid 100] connect(4, {sa_family=AF_INET, sin_port=htons(8080), sin_addr=inet_addr("127.0.0.1")}, 16) = 0',
                '[pid 200] getsockname(5, {sa_family=AF_INET, sin_port=htons(8080), sin_addr=inet_addr("127.0.0.1")}, [16]) = 0',
                f'[pid 200] openat(AT_FDCWD, "{tmp_path / "static" / "app.js"}", O_RDONLY) = 6',
                '[pid 100] lstat("/__sfci_scope_pop__/test:1", 0x1) = -1 ENOENT',
                '[pid 100] lstat("/__sfci_scope_push__/test:2", 0x1) = -1 ENOENT',
                '[pid 100] connect(7, {sa_family=AF_INET, sin_port=htons(8080), sin_addr=inet_addr("127.0.0.1")}, 16) = 0',
                '[pid 200] getsockname(8, {sa_family=AF_INET, sin_port=htons(8080), sin_addr=inet_addr("127.0.0.1")}, [16]) = 0',
                '[pid 100] lstat("/__sfci_scope_pop__/test:2", 0x1) = -1 ENOENT',
            ]
        )
        res = parse_strace_per_scope(
            log_text,
            tmp_path,
            verified_server_pids={"200"},
            complete_server_pids={"200"},
        )
        assert "static/app.js" in res["test:1"]["assets"]
        assert "static/app.js" not in res["test:2"]["assets"]

    def test_promoted_js_stripped_only_when_test_has_module_edge(self) -> None:
        io_data = {
            "assets": ["static/features.js", "data.json"],
            "dirReads": [],
            "unskippable": False,
            "execs": False,
        }
        browser_entry = {
            "assets": [],
            "envKeys": [],
            "dirReads": [],
            "modules": ["static/features.js"],
            "unskippable": False,
        }
        new_assets_browser: set[str] = set()
        _merge_io_into_test(
            browser_entry, io_data, new_assets_browser, set(), {"static/features.js"}
        )
        assert browser_entry["assets"] == ["data.json"]
        assert new_assets_browser == {"data.json"}

        contract_entry = {
            "assets": [],
            "envKeys": [],
            "dirReads": [],
            "modules": [],
            "unskippable": False,
        }
        new_assets_contract: set[str] = set()
        _merge_io_into_test(
            contract_entry, io_data, new_assets_contract, set(), {"static/features.js"}
        )
        assert contract_entry["assets"] == ["data.json", "static/features.js"]
        assert new_assets_contract == {"data.json", "static/features.js"}


class TestScrubTrackedParam:
    def test_hmac_tracked_redacted_param_stays_skippable(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        val = "sk_live_tracked_value_445566"
        monkeypatch.setenv("MY_API_TOKEN", val)
        monkeypatch.setenv("SFCI_HMAC_TRACKED_ENV_KEYS", "MY_API_TOKEN")
        monkeypatch.delenv("SFCI_INPUT_HMAC_TRACKED_ENV_KEYS", raising=False)
        monkeypatch.setenv("SFCI_HMAC_KEY", "k" * 32)
        graph = {
            "tests": [
                {
                    "id": f"t.py::test_p[{val}]",
                    "name": "test_p",
                    "envKeys": ["MY_API_TOKEN"],
                    "unskippable": False,
                }
            ]
        }
        scrub_secret_values_in_graph(graph)
        t = graph["tests"][0]
        assert val not in t["id"]
        assert "<redacted:" in t["id"]
        assert t["unskippable"] is False
        assert "unskippableReason" not in t

    def test_tracked_secret_with_url_cred_untracked_secret_or_missing_env_key_taints(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        tracked_val = "sk_live_tracked_value_445566"
        untracked_val = "sk_live_untracked_value_998877"
        monkeypatch.setenv("MY_API_TOKEN", tracked_val)
        monkeypatch.setenv("OTHER_SECRET_TOKEN", untracked_val)
        monkeypatch.setenv("SFCI_HMAC_TRACKED_ENV_KEYS", "MY_API_TOKEN")
        monkeypatch.delenv("SFCI_INPUT_HMAC_TRACKED_ENV_KEYS", raising=False)
        monkeypatch.setenv("SFCI_HMAC_KEY", "k" * 32)
        graph = {
            "tests": [
                # Tracked secret + URL credential in same test ID -> MUST taint!
                {
                    "id": f"t.py::test_url[{tracked_val}-https://user:pass123@db.local/app]",
                    "name": "test_url",
                    "envKeys": ["MY_API_TOKEN"],
                    "unskippable": False,
                },
                # Tracked secret + untracked secret in same test ID -> MUST taint!
                {
                    "id": f"t.py::test_both[{tracked_val}-{untracked_val}]",
                    "name": "test_both",
                    "envKeys": ["MY_API_TOKEN"],
                    "unskippable": False,
                },
                # Tracked secret in ID but NOT in test's envKeys -> MUST taint!
                {
                    "id": f"t.py::test_missing_env[{tracked_val}]",
                    "name": "test_missing_env",
                    "envKeys": [],
                    "unskippable": False,
                },
            ]
        }
        scrub_secret_values_in_graph(graph)
        for t in graph["tests"]:
            assert tracked_val not in t["id"]
            assert untracked_val not in t["id"]
            assert "user:pass123@" not in t["id"]
            assert t["unskippable"] is True, t
            assert t["unskippableReason"] == "redacted-secret", t

    def test_untracked_redacted_param_taints_preserving_earlier_reason(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        val = "sk_live_tracked_value_445566"
        monkeypatch.setenv("MY_API_TOKEN", val)
        monkeypatch.delenv("SFCI_HMAC_TRACKED_ENV_KEYS", raising=False)
        monkeypatch.delenv("SFCI_INPUT_HMAC_TRACKED_ENV_KEYS", raising=False)
        graph = {
            "tests": [
                {"id": f"t.py::test_p[{val}]", "name": "test_p", "unskippable": False},
                {
                    "id": f"t.py::test_q[{val}]",
                    "name": "test_q",
                    "unskippable": True,
                    "unskippableReason": "secret-env",
                },
            ]
        }
        scrub_secret_values_in_graph(graph)
        first, second = graph["tests"]
        assert first["unskippable"] is True
        assert first["unskippableReason"] == "redacted-secret"
        assert second["unskippableReason"] == "secret-env"

    def test_scrubbed_id_map_and_keep_only_match_graph_form(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        val = "sk_live_tracked_value_445566"
        monkeypatch.setenv("MY_API_TOKEN", val)
        raw = f"t.py::test_p[{val}]"
        scrubbed = _scrubbed_id_map([raw])[raw]
        assert val not in scrubbed
        assert scrubbed.startswith("t.py::test_p[<redacted:")

        plugin = SfciPytestPlugin.__new__(SfciPytestPlugin)
        plugin._stats = {"selectedTests": 0, "skippedTests": 0, "runAll": False}
        plugin._canonical_id = lambda item: item["id"]  # type: ignore[method-assign]
        config = types.SimpleNamespace(
            option=types.SimpleNamespace(),
            hook=types.SimpleNamespace(pytest_deselected=lambda items: None),
        )
        items = [{"id": raw}, {"id": "t.py::test_plain"}]
        plugin._keep_only(config, items, {scrubbed})
        assert items == [{"id": raw}]

        new_val = "sk_live_rotated_value_778899"
        monkeypatch.setenv("MY_API_TOKEN", new_val)
        raw_new = f"t.py::test_p[{new_val}]"
        items_new = [{"id": raw_new}, {"id": "t.py::test_plain"}]
        plugin._keep_only(config, items_new, {_scrubbed_id_map([raw_new])[raw_new]})
        assert items_new == [{"id": raw_new}]


class TestSfciCliIoUringExemption:
    """Round 2 Finding 3: io_uring_setup exemption is bound to harness-spawned cli.ts PIDs outside test scopes."""

    def test_spoofed_argv_and_in_scope_cli_stay_tainted(self, tmp_path: Path) -> None:
        from sfci_py.runner import CLI_SCRIPT

        cli_str = str(CLI_SCRIPT.resolve())
        repo = tmp_path / "repo"
        repo.mkdir()
        (repo / "secret.txt").write_text("data", encoding="utf-8")

        # 1) User binary ./uring_reader passing CLI_SCRIPT in argv inside test scope -> MUST taint & set io_uring_flag
        log_spoof_bin = "\n".join(
            [
                '100 lstat("/__sfci_scope_push__/test:0", 0x0) = -1 ENOENT (No such file or directory)',
                "100 clone3({flags=0}, 88) = 200",
                f'200 execve("./uring_reader", ["./uring_reader", "{cli_str}", "hash"], 0x0) = 0',
                "200 io_uring_setup(256, 0x0) = 4",
                '100 lstat("/__sfci_scope_pop__/test:0", 0x0) = -1 ENOENT (No such file or directory)',
            ]
        )
        obs1: set[str] = set()
        uring1 = [False]
        res1 = parse_strace_per_scope(
            log_spoof_bin, repo, repo, observed_repo_paths=obs1, io_uring_flag=uring1, sfci_cli_pids={"200"}
        )
        assert res1["test:0"]["unskippable"] is True
        assert uring1[0] is True

        # 2) node -e '...' <CLI_SCRIPT> inside test scope -> MUST taint & set io_uring_flag
        log_spoof_node = "\n".join(
            [
                '100 lstat("/__sfci_scope_push__/test:0", 0x0) = -1 ENOENT (No such file or directory)',
                "100 clone3({flags=0}, 88) = 201",
                f'201 execve("/usr/bin/node", ["node", "-e", "process.exit(0)", "{cli_str}"], 0x0) = 0',
                "201 io_uring_setup(256, 0x0) = 4",
                '100 lstat("/__sfci_scope_pop__/test:0", 0x0) = -1 ENOENT (No such file or directory)',
            ]
        )
        obs2: set[str] = set()
        uring2 = [False]
        res2 = parse_strace_per_scope(
            log_spoof_node, repo, repo, observed_repo_paths=obs2, io_uring_flag=uring2, sfci_cli_pids={"201"}
        )
        assert res2["test:0"]["unskippable"] is True
        assert uring2[0] is True

        # 3) Even exact `node <CLI_SCRIPT> hash` spawned INSIDE a test scope MUST taint!
        log_in_scope = "\n".join(
            [
                '100 lstat("/__sfci_scope_push__/test:0", 0x0) = -1 ENOENT (No such file or directory)',
                "100 clone3({flags=0}, 88) = 202",
                f'202 execve("/usr/bin/node", ["node", "{cli_str}", "hash", "--repo", "{repo}"], 0x0) = 0',
                "202 io_uring_setup(256, 0x0) = 4",
                '100 lstat("/__sfci_scope_pop__/test:0", 0x0) = -1 ENOENT (No such file or directory)',
            ]
        )
        obs3: set[str] = set()
        uring3 = [False]
        res3 = parse_strace_per_scope(
            log_in_scope, repo, repo, observed_repo_paths=obs3, io_uring_flag=uring3, sfci_cli_pids={"202"}
        )
        assert res3["test:0"]["unskippable"] is True
        assert uring3[0] is True

        # 4) Unregistered PID running `node <CLI_SCRIPT> hash` outside test scopes MUST still set io_uring_flag!
        log_unreg = "\n".join(
            [
                '100 lstat("/__sfci_scope_push__/test:0", 0x0) = -1 ENOENT (No such file or directory)',
                '100 lstat("/__sfci_scope_pop__/test:0", 0x0) = -1 ENOENT (No such file or directory)',
                "100 clone3({flags=0}, 88) = 203",
                f'203 execve("/usr/bin/node", ["node", "{cli_str}", "hash", "--repo", "{repo}"], 0x0) = 0',
                "203 io_uring_setup(256, 0x0) = 4",
            ]
        )
        obs4: set[str] = set()
        uring4 = [False]
        parse_strace_per_scope(log_unreg, repo, repo, observed_repo_paths=obs4, io_uring_flag=uring4)
        assert uring4[0] is True

        # 5) Genuine harness-spawned `node <CLI_SCRIPT> hash` registered in sfci_cli_pids outside scopes stays clean!
        obs5: set[str] = set()
        uring5 = [False]
        res5 = parse_strace_per_scope(
            log_unreg, repo, repo, observed_repo_paths=obs5, io_uring_flag=uring5, sfci_cli_pids={"203"}
        )
        assert res5["test:0"]["unskippable"] is False
        assert uring5[0] is False

    def test_dualstack_localhost_refused_probe_does_not_taint(self, tmp_path: Path) -> None:
        repo = tmp_path / "repo"
        repo.mkdir()
        # Server binds 127.0.0.1:45123; client resolving "localhost" probes ::1:45123 (ECONNREFUSED)
        # before succeeding on 127.0.0.1:45123 -> MUST stay skippable.
        log_ok = "\n".join(
            [
                '100 lstat("/__sfci_scope_push__/test:0", 0x0) = -1 ENOENT (No such file or directory)',
                '100 bind(3, {sa_family=AF_INET, sin_port=htons(45123), sin_addr=inet_addr("127.0.0.1")}, 16) = 0',
                '100 connect(4, {sa_family=AF_INET6, sin6_port=htons(45123), sin6_flowinfo=htonl(0), inet_pton(AF_INET6, "::1", &sin6_addr), sin6_scope_id=0}, 28) = -1 ECONNREFUSED (Connection refused)',
                '100 connect(5, {sa_family=AF_INET, sin_port=htons(45123), sin_addr=inet_addr("127.0.0.1")}, 16) = 0',
                '100 lstat("/__sfci_scope_pop__/test:0", 0x0) = -1 ENOENT (No such file or directory)',
            ]
        )
        res_ok = parse_strace_per_scope(log_ok, repo, repo)
        assert res_ok["test:0"]["unskippable"] is False

        # Successful connect to unbound ::1:45123 MUST still taint!
        log_succ = log_ok.replace("= -1 ECONNREFUSED (Connection refused)", "= 0")
        res_succ = parse_strace_per_scope(log_succ, repo, repo)
        assert res_succ["test:0"]["unskippable"] is True

        # Refused connect to an unbound port MUST still taint!
        log_other_port = log_ok.replace("sin6_port=htons(45123)", "sin6_port=htons(45999)")
        res_other = parse_strace_per_scope(log_other_port, repo, repo)
        assert res_other["test:0"]["unskippable"] is True


def test_incremental_merge_preserves_e2e_mode_and_drops_stale_bodies(tmp_path: Path) -> None:
    from sfci_py.incremental import merge_incremental

    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "test_a.py").write_text("STATE = []\ndef test_a():\n    STATE.append(1)\n", encoding="utf-8")

    prior = {
        "version": 3,
        "language": "python",
        "baseCommit": "aaa",
        "hmacKeyFingerprint": "",
        "meta": {"os": "linux", "runtimeVersion": "python-3.12.0", "adapterVersion": "0.7.0"},
        "globalHashes": {"runtime:python": "3.12.0"},
        "envSnapshot": {},
        "dirHashes": {},
        "fileHashes": {},
        "assetHashes": {},
        "testFileHashes": {"test_a.py": "old_raw_hash"},
        "testFileBodies": {"test_a.py": {"skeleton": "old_skel", "bodies": {"test_a": "old_body"}}},
        "tests": [
            {
                "id": "test_a.py::test_a",
                "file": "test_a.py",
                "name": "test_a",
                "durationMs": 1.0,
                "modules": [],
                "functions": [],
                "assets": [],
                "envKeys": [],
                "dirReads": [],
                "unskippable": False,
            }
        ],
    }
    subset = {
        "version": 3,
        "language": "python",
        "baseCommit": "bbb",
        "hmacKeyFingerprint": "",
        "meta": {
            "os": "linux",
            "runtimeVersion": "python-3.12.0",
            "adapterVersion": "0.7.0",
            "e2eMode": True,
        },
        "globalHashes": {"runtime:python": "3.12.0"},
        "envSnapshot": {},
        "dirHashes": {},
        "fileHashes": {},
        "assetHashes": {},
        "testFileHashes": {"test_a.py": "new_raw_hash"},
        "tests": [
            {
                "id": "test_a.py::test_a",
                "file": "test_a.py",
                "name": "test_a",
                "durationMs": 1.0,
                "modules": [],
                "functions": [],
                "assets": [],
                "envKeys": [],
                "dirReads": [],
                "unskippable": False,
            }
        ],
    }
    merged = merge_incremental(
        prior, subset, ["test_a.py::test_a"], ["test_a.py::test_a"], repo
    )
    assert merged["meta"].get("e2eMode") is True
    assert "testFileBodies" not in merged


def test_python_hasher_bails_on_non_function_and_external_fixtures() -> None:
    from sfci_py.hasher import hash_python_test_file

    mod_fixture = (
        "import pytest\n"
        "@pytest.fixture(scope='module')\n"
        "def buf():\n"
        "    return []\n"
        "def test_write(buf):\n"
        "    buf.append(1)\n"
        "def test_read(buf):\n"
        "    assert buf == [1]\n"
    )
    assert hash_python_test_file(mod_fixture, "test_mod.py") is None

    conftest_fixture = (
        "def test_write(shared_buf):\n"
        "    shared_buf.append(1)\n"
        "def test_read(shared_buf):\n"
        "    assert shared_buf == [1]\n"
    )
    assert hash_python_test_file(conftest_fixture, "test_ext.py") is None


def test_short_five_char_secret_is_scrubbed_from_python_graph(monkeypatch, tmp_path: Path) -> None:
    from sfci_py.runner import safe_write_graph_json, scrub_secret_values_in_graph

    monkeypatch.setenv("API_SECRET_TOKEN", "s3cr5")
    g = {
        "tests": [
            {
                "id": "test_auth.py::test_tok[s3cr5]",
                "name": "test_tok[s3cr5]",
                "envKeys": [],
                "unskippable": False,
            }
        ]
    }
    scrub_secret_values_in_graph(g)
    assert "s3cr5" not in g["tests"][0]["id"]
    assert g["tests"][0]["unskippable"] is True
    assert g["tests"][0]["unskippableReason"] == "redacted-secret"

    # 4-char API_KEY=test placeholder must NOT match "test" in test_calc.py or block graph saving
    monkeypatch.delenv("API_SECRET_TOKEN", raising=False)
    monkeypatch.setenv("API_KEY", "test")
    graph_out = tmp_path / ".sfci" / "graph.json"
    clean_graph = {
        "version": 3,
        "language": "python",
        "baseCommit": "0" * 40,
        "hmacKeyFingerprint": "",
        "meta": {"os": "linux", "runtimeVersion": "python-3.12.0", "adapterVersion": "0.7.0"},
        "globalHashes": {"runtime:python": "3.12.0"},
        "envSnapshot": {},
        "dirHashes": {},
        "fileHashes": {},
        "assetHashes": {},
        "testFileHashes": {"test_calc.py": "abc"},
        "tests": [
            {
                "id": "test_calc.py::test_add",
                "file": "test_calc.py",
                "name": "test_add",
                "durationMs": 1.0,
                "modules": [],
                "functions": [],
                "assets": [],
                "envKeys": [],
                "dirReads": [],
                "unskippable": False,
            }
        ],
    }
    scrub_secret_values_in_graph(clean_graph)
    assert safe_write_graph_json(graph_out, clean_graph) is True
    assert graph_out.is_file()
    saved = json.loads(graph_out.read_text(encoding="utf-8"))
    assert saved["tests"][0]["id"] == "test_calc.py::test_add"
    assert saved["tests"][0]["unskippable"] is False


def test_python_stateless_and_body_isolation_bypasses(tmp_path: Path) -> None:
    from sfci_py.hasher import hash_python_source, hash_python_test_file

    # Pure calc module stays stateless: True
    assert (
        hash_python_source(
            "def add(a, b=1):\n    buf = []\n    buf.append(a + b)\n    return buf[0]\n"
        )["stateless"]
        is True
    )

    # Alias, default-param, lambda-default, param mutation, aug-assign, and decimal bypasses fail closed
    for label, src in [
        ("alias", "def box(): pass\ndef put(v):\n    b = box\n    b.v = v\n"),
        ("default_symbol", "def box(): pass\ndef put(v, b=box):\n    b.v = v\n"),
        ("default_list", "def put(v, b=[]):\n    b.append(v)\n"),
        ("lambda_default", "def put(v):\n    f = lambda b=[]: b.append(v)\n    return f()\n"),
        ("param_append", "def put(v, b):\n    b.append(v)\n"),
        ("param_iadd", "def put(v, b):\n    b += [v]\n"),
        ("nested_sub", "def box(): pass\ndef put(v):\n    d = {}\n    d['b'] = box\n    d['b'].v = v\n"),
        ("decimal_ctx", "import decimal\ndef f():\n    return decimal.Decimal('1.0')\n"),
    ]:
        assert hash_python_source(src)["stateless"] is False, f"{label} should be stateless=False"

    # Test-file import allowlist: random/os/sys/etc. and pytest.MonkeyPatch bail out
    for mod in (
        "random",
        "os",
        "sys",
        "time",
        "logging",
        "unittest",
        "locale",
        "decimal",
        "warnings",
        "sqlite3",
        "subprocess",
        "pathlib",
        "tempfile",
        "shutil",
    ):
        assert (
            hash_python_test_file(
                f"import {mod}\ndef test_a():\n    assert True\ndef test_b():\n    assert True\n",
                "test_mod.py",
                repo_root=tmp_path,
            )
            is None
        ), f"import {mod} must bail out of body isolation"

    assert (
        hash_python_test_file(
            "import pytest\ndef test_a():\n    mp = pytest.MonkeyPatch()\n    mp.setenv('X', '1')\ndef test_b():\n    assert True\n",
            "test_mp.py",
            repo_root=tmp_path,
        )
        is None
    )

    # Repo module inside repo_root + pure stdlib (math/typing/dataclasses) + pytest allowed
    (tmp_path / "calc.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
    pure_test = (
        "import math\n"
        "import pytest\n"
        "from calc import add\n"
        "def test_a():\n    assert add(1, 2) == int(math.sqrt(9))\n"
        "def test_b():\n    assert add(2, 3) == 5\n"
    )
    bodies = hash_python_test_file(pure_test, "test_calc.py", repo_root=tmp_path)
    assert bodies is not None and set(bodies["bodies"].keys()) == {"test_a", "test_b"}
    # Without repo_root, importing `calc` fails closed
    assert hash_python_test_file(pure_test, "test_calc.py") is None
