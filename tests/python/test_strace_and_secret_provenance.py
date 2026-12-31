"""Tests for strace_tracer signal-ownership reconciliation and strict secret-env provenance."""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "src" / "adapters" / "python"))

from sfci_py.runner import SecretEnvProvenance, parse_hmac_tracked_env_keys
from sfci_py.strace_tracer import (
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
