#!/usr/bin/env python3
"""
sfci End-to-End Adversarial Battle-Test Gauntlet (Python + TypeScript/Node + Rust).

Drives the Python, TypeScript, and Rust gauntlets through the REAL shipping path:
  - Python: `node src/action-entry.ts` -> `pytest -p sfci_py.pytest_sfci` -> `src/cli.ts`
  - TypeScript: `node src/action-entry.ts` -> Vitest V8 setupFile -> whole-file execution (no `-t`)
  - Rust: `node src/action-entry.ts` -> Cargo workspace execution (`benchmarks/gauntlet/run-rust-gauntlet.ts`)

Run everything (276 cases) from this one command: `python3 benchmarks/gauntlet/run-gauntlet.py`.
Pass `--skip-rust` only for local Python/TypeScript-only iteration; CI never skips Rust.

Every bug case:
  1. Asserts ground truth ACTUALLY fails in a fresh pytest process (no vacuous passes)
  2. Runs selection AND execution through the real `action-entry.ts` pipeline
  3. Verifies non-zero exit code on every bug case (and exit 0 on comment-only / 0-selected cases)
  4. Enforces precision floors so "run everything" cannot pass
"""
from __future__ import annotations

import argparse
import copy
import http.server
import json
import os
import re
import shutil
import socket
import socketserver
import sqlite3
import subprocess
import sys
import tempfile
import threading
from pathlib import Path
from unittest import mock

SFCI_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(SFCI_ROOT / "src" / "adapters" / "python"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from cases_py_e2e import EXPECTED_PY_E2E_CASES, run_py_e2e_cases  # noqa: E402
from cases_ts_e2e import EXPECTED_TS_E2E_CASES, run_ts_e2e_cases  # noqa: E402
from sfci_py.runner import is_secret_env_key  # noqa: E402

ACTION_ENTRY = SFCI_ROOT / "src" / "action-entry.ts"
TS_GAUNTLET = Path(__file__).resolve().parent / "run-ts-gauntlet.ts"
RUST_GAUNTLET = Path(__file__).resolve().parent / "run-rust-gauntlet.ts"
EXPECTED_PY_CASES = 120
EXPECTED_TS_CASES = 72
EXPECTED_RUST_CASES = 33
GAUNTLET_HMAC_KEY = "sfci-gauntlet-test-hmac-key-never-leak"


def resolve_pytest_python() -> str:
    for candidate in (
        SFCI_ROOT / ".venv" / "bin" / "python",
        Path(sys.executable),
    ):
        if candidate.exists():
            rc = subprocess.run(
                [str(candidate), "-m", "pytest", "--version"],
                capture_output=True,
            ).returncode
            if rc == 0:
                return str(candidate)
    raise RuntimeError("No Python interpreter with pytest found (run `uv venv .venv && uv pip install pytest`).")


PY_BIN = resolve_pytest_python()


def create_battle_repo(root: Path, http_port: int, tcp_port: int) -> None:
    (root / "app").mkdir(parents=True)
    (root / "src" / "mylib").mkdir(parents=True)
    (root / "config").mkdir()
    (root / "migrations").mkdir()
    (root / "data").mkdir()
    (root / "requirements.txt").write_text("requests==2.31.0\n")
    (root / "config" / "rates.json").write_text(json.dumps({"tax": 0.08}))
    (root / "config" / "boot.json").write_text(json.dumps({"banner": "v1"}))
    (root / "config" / "v1.json").write_text(json.dumps({"env": "v1"}))
    (root / "config" / "v2.json").write_text(json.dumps({"env": "v2"}))
    (root / "config" / "active.json").symlink_to("v1.json")
    (root / "migrations" / "001_init.sql").write_text("CREATE TABLE t (id INT);")

    db_path = root / "data" / "app.db"
    con = sqlite3.connect(db_path)
    con.execute("CREATE TABLE kv (k TEXT PRIMARY KEY, v TEXT)")
    con.execute("INSERT INTO kv VALUES ('mode', 'alpha')")
    con.commit()
    con.close()

    (root / "app" / "__init__.py").write_text("")
    (root / "src" / "mylib" / "__init__.py").write_text("")
    (root / "src" / "mylib" / "core.py").write_text(
        "MAGIC = 42\n"
        "def get_magic():\n"
        "    return MAGIC\n"
    )

    (root / "app" / "conftest_helper.py").write_text(
        "def boot_banner_tag():\n"
        "    return 'conftest-v1'\n"
        "\n"
        "def session_seed_value():\n"
        "    return 777\n"
    )

    (root / "app" / "singleton.py").write_text(
        "_CFG = None\n"
        "\n"
        "def warm_cfg():\n"
        "    global _CFG\n"
        "    _CFG = 'ready-v1'\n"
        "    return _CFG\n"
        "\n"
        "def read_cfg():\n"
        "    return _CFG\n"
    )

    (root / "app" / "lazy_mod.py").write_text(
        "LAZY_CONST = 11\n"
    )

    (root / "app" / "documented.py").write_text(
        'def endpoint():\n'
        '    """v1 endpoint docs"""\n'
        '    return 1\n'
    )

    (root / "conftest.py").write_text(
        "import sys\n"
        "from pathlib import Path\n"
        "import pytest\n"
        "sys.path.insert(0, str(Path(__file__).resolve().parent / 'src'))\n"
        "from app.conftest_helper import boot_banner_tag, session_seed_value\n"
        "\n"
        "CONFTEST_TAG = boot_banner_tag()\n"
        "\n"
        "@pytest.fixture(scope='session')\n"
        "def shared_seed():\n"
        "    return session_seed_value()\n"
        "\n"
        "@pytest.fixture(scope='session')\n"
        "def conftest_tag():\n"
        "    return CONFTEST_TAG\n"
        "\n"
        "def pytest_runtest_setup(item):\n"
        "    pass\n"
    )

    (root / "app" / "utils.py").write_text(
        "import functools\n"
        "TAX_RATE = 0.08\n"
        "\n"
        "def double_wrapper(fn):\n"
        "    def inner(x):\n"
        "        return fn(x) * 2\n"
        "    return inner\n"
        "\n"
        "@double_wrapper\n"
        "def wrapped_calc(x):\n"
        "    return x + 1\n"
        "\n"
        "def make_adder(k):\n"
        "    return lambda x: x + k\n"
        "\n"
        "add_five = make_adder(5)\n"
        "\n"
        "def default_arg_fn(x, mult=2):\n"
        "    return x * mult\n"
        "\n"
        "def price_with_const(p):\n"
        "    return round(p * (1 + TAX_RATE), 2)\n"
        "\n"
        "def lru_helper(n):\n"
        "    return n * 10\n"
        "\n"
        "@functools.lru_cache(maxsize=32)\n"
        "def cached_compute(n):\n"
        "    return lru_helper(n) + 1\n"
        "\n"
        "def dup_fn():\n"
        "    return 1\n"
        "\n"
        "def dup_fn():\n"
        "    return 2\n"
        "\n"
        "async def async_calc(x):\n"
        "    return x + 50\n"
        "\n"
        "def _gen_factory():\n"
        "    i = 0\n"
        "    while True:\n"
        "        i += 1\n"
        "        yield i * 10\n"
        "\n"
        "SHARED_GEN = _gen_factory()\n"
        "\n"
        "def next_from_gen():\n"
        "    return next(SHARED_GEN)\n"
        "\n"
        "def pool_worker(n):\n"
        "    return n * n\n"
        "\n"
        "def lazy_src_lookup():\n"
        "    import mylib.core\n"
        "    return mylib.core.get_magic()\n"
        "\n"
        + "\n".join(f"def util_{i}(x):\n    return x + {i}\n" for i in range(10))
    )

    (root / "app" / "models.py").write_text(
        "from dataclasses import dataclass\n"
        "\n"
        "class DomainError(ValueError):\n"
        "    pass\n"
        "\n"
        "def trigger_error():\n"
        "    raise DomainError('bad')\n"
        "\n"
        "class BaseEngine:\n"
        "    def score(self, x):\n"
        "        return x * 10\n"
        "\n"
        "class FastEngine(BaseEngine):\n"
        "    pass\n"
        "\n"
        "def run_engine(x):\n"
        "    return FastEngine().score(x)\n"
        "\n"
        "class PropBox:\n"
        "    def val(self):\n"
        "        return 42\n"
        "\n"
        "@dataclass(frozen=False)\n"
        "class MutableRecord:\n"
        "    x: int\n"
        "\n"
        "class MetaA(type):\n"
        "    tag = 'A'\n"
        "\n"
        "class MetaB(type):\n"
        "    tag = 'B'\n"
        "\n"
        "class Tagged(metaclass=MetaA):\n"
        "    pass\n"
        "\n"
        "ROUTES = []\n"
        "def route(path):\n"
        "    def dec(fn):\n"
        "        ROUTES.append(path)\n"
        "        return fn\n"
        "    return dec\n"
        "\n"
        "class ApiController:\n"
        "    @route('/v1')\n"
        "    def ping(self):\n"
        "        return 'pong'\n"
    )

    (root / "app" / "impl.py").write_text(
        "def algo_v1(x):\n"
        "    return x + 100\n"
        "\n"
        "def algo_v2(x):\n"
        "    return x + 999\n"
    )
    (root / "app" / "barrel.py").write_text("from app.impl import algo_v1 as active_algo\n")

    (root / "app" / "registry.py").write_text(
        "HANDLERS = []\n"
        "def register(fn):\n"
        "    HANDLERS.append(fn)\n"
        "    return fn\n"
        "def run_all(x):\n"
        "    return [h(x) for h in HANDLERS]\n"
    )
    (root / "app" / "plugins.py").write_text(
        "from app.registry import register\n"
        "@register\n"
        "def p_alpha(x):\n"
        "    return x + 1\n"
    )

    (root / "app" / "boot_cfg.py").write_text(
        "import json, os\n"
        "from pathlib import Path\n"
        "ROOT = Path(__file__).resolve().parents[1]\n"
        "BOOT_BANNER = json.loads((ROOT / 'config' / 'boot.json').read_text())['banner']\n"
        "BOOT_TIER = os.environ.get('SFCI_BOOT_TIER', 'free')\n"
        "def get_boot_info():\n"
        "    return (BOOT_BANNER, BOOT_TIER)\n"
    )

    (root / "app" / "io_ops.py").write_text(
        "import concurrent.futures, json, os, socket, sqlite3, urllib.request\n"
        "from pathlib import Path\n"
        "from app.utils import pool_worker\n"
        "\n"
        "_POOLED_SOCK = None\n"
        "\n"
        "def read_tax_json(root_dir):\n"
        "    return json.loads((Path(root_dir) / 'config' / 'rates.json').read_text())['tax']\n"
        "\n"
        "def read_mode_env():\n"
        "    return os.environ.get('SFCI_GAUNTLET_MODE', 'prod')\n"
        "\n"
        "def read_opt_flag():\n"
        "    return os.environ.get('SFCI_OPT_FLAG')\n"
        "\n"
        "def read_bytes_flag():\n"
        "    return os.environb.get(b'SFCI_BYTES_FLAG', b'off')\n"
        "\n"
        "def count_migrations(root_dir):\n"
        "    return len([e for e in os.listdir(Path(root_dir) / 'migrations') if e.endswith('.sql')])\n"
        "\n"
        "def has_feature_flag(root_dir):\n"
        "    return (Path(root_dir) / 'config' / 'feature.flag').exists()\n"
        "\n"
        "def read_symlink_config(root_dir):\n"
        "    return json.loads((Path(root_dir) / 'config' / 'active.json').read_text())['env']\n"
        "\n"
        "def read_sqlite_mode(root_dir):\n"
        "    con = sqlite3.connect(Path(root_dir) / 'data' / 'app.db')\n"
        "    try:\n"
        "        return con.execute(\"SELECT v FROM kv WHERE k='mode'\").fetchone()[0]\n"
        "    finally:\n"
        "        con.close()\n"
        "\n"
        "def run_os_system_check(root_dir):\n"
        "    flag = Path(root_dir) / 'config' / 'os_fail.flag'\n"
        "    rc = os.system(f'test ! -f {flag}')\n"
        "    return rc == 0\n"
        "\n"
        "def run_process_pool(n):\n"
        "    with concurrent.futures.ProcessPoolExecutor(max_workers=1) as ex:\n"
        "        return ex.submit(pool_worker, n).result()\n"
        "\n"
        f"def fetch_external_service():\n"
        f"    with urllib.request.urlopen('http://127.0.0.1:{http_port}/status', timeout=2) as r:\n"
        f"        return r.read().decode()\n"
        "\n"
        f"def pooled_tcp_ping():\n"
        f"    global _POOLED_SOCK\n"
        f"    if _POOLED_SOCK is None:\n"
        f"        _POOLED_SOCK = socket.create_connection(('127.0.0.1', {tcp_port}), timeout=2)\n"
        f"    _POOLED_SOCK.sendall(b'ping\\n')\n"
        f"    return _POOLED_SOCK.recv(64).decode().strip()\n"
    )

    (root / "test_suite.py").write_text(
        "import asyncio, importlib, os\n"
        "from pathlib import Path\n"
        "import app.plugins\n"
        "from app import utils, models, barrel, registry, io_ops, boot_cfg, singleton, documented\n"
        "\n"
        "ROOT = Path(__file__).resolve().parent\n"
        "\n"
        "def test_util_0(): assert utils.util_0(10) == 10\n"
        "def test_util_1(): assert utils.util_1(10) == 11\n"
        "def test_util_2(): assert utils.util_2(10) == 12\n"
        "def test_util_3(): assert utils.util_3(10) == 13\n"
        "def test_util_4(): assert utils.util_4(10) == 14\n"
        "def test_util_5(): assert utils.util_5(10) == 15\n"
        "def test_util_6(): assert utils.util_6(10) == 16\n"
        "def test_util_7(): assert utils.util_7(10) == 17\n"
        "def test_util_8(): assert utils.util_8(10) == 18\n"
        "def test_util_9(): assert utils.util_9(10) == 19\n"
        "def test_dynamic_getattr(): assert getattr(utils, 'util_' + str(4))(10) == 14\n"
        "def test_price_const(): assert utils.price_with_const(100) == 108.0\n"
        "def test_wrapped_calc(): assert utils.wrapped_calc(4) == 10\n"
        "def test_closure_factory(): assert utils.add_five(3) == 8\n"
        "def test_default_arg(): assert utils.default_arg_fn(5) == 10\n"
        "def test_lru_1_warm(): assert utils.cached_compute(4) == 41\n"
        "def test_lru_2_hit(): assert utils.cached_compute(4) == 41\n"
        "def test_dup_def(): assert utils.dup_fn() == 2\n"
        "def test_gen_resume(): assert utils.next_from_gen() == 10\n"
        "def test_async_calc(): assert asyncio.run(utils.async_calc(5)) == 55\n"
        "def test_lazy_src_import(): assert utils.lazy_src_lookup() == 42\n"
        "def test_session_fixture_1(shared_seed): assert shared_seed == 777\n"
        "def test_session_fixture_2(shared_seed): assert shared_seed == 777\n"
        "def test_conftest_boot_tag(conftest_tag): assert conftest_tag == 'conftest-v1'\n"
        "def test_subclass_dispatch(): assert models.run_engine(3) == 30\n"
        "def test_exception_hierarchy():\n"
        "    try:\n"
        "        models.trigger_error()\n"
        "        assert False\n"
        "    except ValueError:\n"
        "        pass\n"
        "def test_prop_box(): assert models.PropBox().val() == 42\n"
        "def test_dataclass_mut():\n"
        "    r = models.MutableRecord(1)\n"
        "    r.x = 2\n"
        "    assert r.x == 2\n"
        "def test_metaclass_tag(): assert models.Tagged.tag == 'A'\n"
        "def test_route_decorator(): assert '/v1' in models.ROUTES\n"
        "def test_barrel_reexport(): assert barrel.active_algo(5) == 105\n"
        "def test_import_time_registry(): assert registry.run_all(5) == [6]\n"
        "def test_boot_config(): assert boot_cfg.get_boot_info() == ('v1', 'free')\n"
        "def test_json_config(): assert io_ops.read_tax_json(ROOT) == 0.08\n"
        "def test_env_var(): assert io_ops.read_mode_env() == 'prod'\n"
        "def test_unset_env_flag(): assert io_ops.read_opt_flag() is None\n"
        "def test_bytes_env_flag(): assert io_ops.read_bytes_flag() == b'off'\n"
        "def test_dir_migrations(): assert io_ops.count_migrations(ROOT) == 1\n"
        "def test_path_exists_neg(): assert io_ops.has_feature_flag(ROOT) is False\n"
        "def test_symlink_cfg(): assert io_ops.read_symlink_config(ROOT) == 'v1'\n"
        "def test_sqlite_read(): assert io_ops.read_sqlite_mode(ROOT) == 'alpha'\n"
        "def test_os_system(): assert io_ops.run_os_system_check(ROOT) is True\n"
        "def test_process_pool(): assert io_ops.run_process_pool(6) == 36\n"
        "def test_external_http(): assert io_ops.fetch_external_service() == 'ok-v1'\n"
        "def test_pool_1_open(): assert io_ops.pooled_tcp_ping() == 'pong-v1'\n"
        "def test_pool_2_reuse(): assert io_ops.pooled_tcp_ping() == 'pong-v1'\n"
        "def test_singleton_1_warm(): assert singleton.warm_cfg() == 'ready-v1'\n"
        "def test_singleton_2_read(): assert singleton.read_cfg() == 'ready-v1'\n"
        "def test_lazy_imp_1(): assert importlib.import_module('app.lazy_mod').LAZY_CONST == 11\n"
        "def test_lazy_imp_2(): assert importlib.import_module('app.lazy_mod').LAZY_CONST == 11\n"
        "def test_dynamic_fixture(request): assert request.getfixturevalue('shared_seed') == 777\n"
        "def test_docstring_inspect(): assert documented.endpoint.__doc__ == 'v1 endpoint docs'\n"
    )


def parse_pytest_failed(output: str) -> list[str]:
    failed = []
    for line in output.splitlines():
        m = re.match(r"^(?:FAILED|ERROR)\s+([^\s]+)", line.strip())
        if m:
            failed.append(m.group(1))
    return sorted(set(failed))


_VOLATILE_SHELL_ENV_KEYS = ("OLDPWD", "SHLVL", "DIRSTACK", "PROMPT_COMMAND")


def _gauntlet_child_env() -> dict[str, str]:
    """Copy os.environ without volatile shell directory vars or ambient host secrets."""
    env = dict(os.environ)
    for k in _VOLATILE_SHELL_ENV_KEYS:
        env.pop(k, None)
    for k in list(env):
        if is_secret_env_key(k):
            env.pop(k, None)
    return env


def run_pytest_ground_truth(
    root: Path, env_overrides: dict[str, str] | None = None, cmd_prefix: tuple[str, ...] = ()
) -> tuple[int, list[str]]:
    env = _gauntlet_child_env()
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    if env_overrides:
        env.update(env_overrides)
    proc = subprocess.run(
        [*cmd_prefix, PY_BIN, "-m", "pytest", "-q", "--tb=no"],
        cwd=str(root),
        env=env,
        capture_output=True,
        text=True,
    )
    return proc.returncode, parse_pytest_failed(proc.stdout + "\n" + proc.stderr)


def run_action_entry(
    root: Path,
    mode: str,
    env_overrides: dict[str, str] | None = None,
    hmac_key: str | None = GAUNTLET_HMAC_KEY,
    disable_strace: bool = False,
    pytest_args: str = "-q --tb=no",
    cmd_prefix: tuple[str, ...] = (),
) -> tuple[int, dict[str, str], str]:
    with tempfile.NamedTemporaryFile(prefix="sfci-ghout-", suffix=".txt", delete=False) as tf:
        gh_out = Path(tf.name)
    try:
        env = _gauntlet_child_env()
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        env["SFCI_INPUT_MODE"] = mode
        env["SFCI_INPUT_LANGUAGE"] = "python"
        env["SFCI_INPUT_SCOPE"] = str(root)
        env["SFCI_INPUT_PYTHON_BIN"] = PY_BIN
        env["SFCI_INPUT_PYTEST_ARGS"] = pytest_args
        env["GITHUB_OUTPUT"] = str(gh_out)
        if disable_strace:
            env["SFCI_DISABLE_STRACE"] = "1"
        else:
            env.pop("SFCI_DISABLE_STRACE", None)
        if hmac_key is not None:
            env["SFCI_HMAC_KEY"] = hmac_key
        else:
            env.pop("SFCI_HMAC_KEY", None)
        if env_overrides:
            env.update(env_overrides)
        proc = subprocess.run(
            [*cmd_prefix, "node", str(ACTION_ENTRY)],
            cwd=str(SFCI_ROOT),
            env=env,
            capture_output=True,
            text=True,
        )
        outputs: dict[str, str] = {}
        if gh_out.exists():
            for line in gh_out.read_text(encoding="utf-8").splitlines():
                if "=" in line:
                    k, v = line.split("=", 1)
                    outputs[k.strip()] = v.strip()
        return proc.returncode, outputs, proc.stdout + "\n" + proc.stderr
    finally:
        gh_out.unlink(missing_ok=True)


def _init_git(r: Path) -> None:
    subprocess.check_call(["git", "init", "-q"], cwd=str(r))
    subprocess.check_call(["git", "config", "user.email", "ci@example.com"], cwd=str(r))
    subprocess.check_call(["git", "config", "user.name", "ci"], cwd=str(r))
    subprocess.check_call(["git", "add", "."], cwd=str(r))
    subprocess.check_call(["git", "commit", "-q", "-m", "init"], cwd=str(r))


def run_standalone_python_council3_cases() -> int:
    """Run 7 isolated end-to-end Python cases (Cases 51-57) and return count of failures."""
    failures = 0

    def report(ok: bool, label: str, detail: str = "") -> None:
        nonlocal failures
        if not ok:
            failures += 1
        status = "PASS" if ok else "FAIL"
        print(f"{status:10s} | standalone       | {label}")
        if not ok and detail:
            print(detail[:500])

    # Case 51: Linux strace with ctypes.CDLL(None).system(...) external flag OUTSIDE repo
    with (
        tempfile.TemporaryDirectory(prefix="sfci-py-strace-ctypes-") as td,
        tempfile.TemporaryDirectory(prefix="sfci-py-strace-ext-") as ext_td,
    ):
        r = Path(td)
        ext_flag = Path(ext_td) / "ext.flag"
        (r / "test_ctypes.py").write_text(
            "import ctypes\n"
            "def test_ctypes_sys():\n"
            f"    rc = ctypes.CDLL(None).system('test ! -f {ext_flag}'.encode())\n"
            "    assert rc == 0\n"
            "def test_pure():\n"
            "    assert 1 + 1 == 2\n"
        )
        _init_git(r)
        rc_rec, _, out_rec = run_action_entry(r, "record", disable_strace=False)
        g51 = json.loads((r / ".sfci" / "graph.json").read_text(encoding="utf-8")) if (r / ".sfci" / "graph.json").exists() else {}
        ctypes_rec = [t for t in g51.get("tests", []) if "test_ctypes_sys" in t["id"]]
        is_unskippable = bool(ctypes_rec and ctypes_rec[0]["unskippable"] is True)
        ext_flag.write_text("boom\n")
        gt_rc, gt_fail = run_pytest_ground_truth(r)
        rc_sel, outputs, out_sel = run_action_entry(r, "select", disable_strace=False)
        sel_fail = set(parse_pytest_failed(out_sel))
        ok = (
            rc_rec == 0
            and is_unskippable
            and outputs.get("run-all") == "false"
            and gt_rc != 0
            and bool(gt_fail)
            and rc_sel != 0
            and set(gt_fail) <= sel_fail
        )
        report(
            ok,
            "51. Linux strace captures ctypes.CDLL(None).system() external flag (outside repo, run-all=false)",
            f"unskippable={is_unskippable} out={outputs}\n{out_rec}{out_sel}",
        )

    # Case 52: @pytest.mark.parametrize with secret env var -> zero plaintext leak in graph.json
    with tempfile.TemporaryDirectory(prefix="sfci-py-param-secret-") as td:
        r = Path(td)
        secret_val = "sk_live_super_secret_param_999999"
        (r / "test_secret_param.py").write_text(
            "import os, pytest\n"
            "@pytest.mark.parametrize('tok', [os.environ.get('API_SECRET_TOKEN', '')])\n"
            "def test_tok(tok):\n"
            "    assert len(tok) > 0\n"
        )
        _init_git(r)
        rc_rec, _, out_rec = run_action_entry(
            r, "record", env_overrides={"API_SECRET_TOKEN": secret_val}
        )
        raw = (r / ".sfci" / "graph.json").read_text(encoding="utf-8") if (r / ".sfci" / "graph.json").exists() else ""
        ok = rc_rec == 0 and bool(raw) and secret_val not in raw
        report(ok, "52. @pytest.mark.parametrize secret scrubbed from graph.json", out_rec)

    # Case 53: @pytest.mark.skip test -> no false executed-count invariant double full run
    with tempfile.TemporaryDirectory(prefix="sfci-py-skip-") as td:
        r = Path(td)
        (r / "calc.py").write_text("def add(a, b): return a + b\n")
        (r / "test_skip.py").write_text(
            "import pytest, calc\n"
            "@pytest.mark.skip(reason='known skip')\n"
            "def test_skipped():\n"
            "    assert False\n"
            "def test_ok():\n"
            "    assert calc.add(1, 2) == 3\n"
        )
        _init_git(r)
        rc_rec, _, out_rec = run_action_entry(r, "record")
        (r / "test_skip.py").write_text(
            "# comment\nimport pytest, calc\n"
            "@pytest.mark.skip(reason='known skip')\n"
            "def test_skipped():\n"
            "    assert False\n"
            "def test_ok():\n"
            "    assert calc.add(1, 2) == 3\n"
        )
        rc_sel, outputs, out_sel = run_action_entry(r, "select")
        ok = (
            rc_rec == 0
            and rc_sel == 0
            and "executed-count invariant violated" not in out_sel
        )
        report(ok, "53. @pytest.mark.skip recorded cleanly without executed-count false alarm", out_sel)

    # Case 54: Quoted pytest-args '-k "not slow"'
    with tempfile.TemporaryDirectory(prefix="sfci-py-quoted-args-") as td:
        r = Path(td)
        (r / "test_q.py").write_text(
            "def test_fast(): assert True\n"
            "def test_slow(): assert False\n"
        )
        _init_git(r)
        rc_rec, _, out_rec = run_action_entry(r, "record", pytest_args='-q -k "not slow"')
        rc_sel, outputs, out_sel = run_action_entry(r, "select", pytest_args='-q -k "not slow"')
        ok = rc_rec == 0 and rc_sel == 0 and outputs.get("total-tests") == "1"
        report(ok, '54. Quoted pytest-args \'-k "not slow"\' parsed cleanly', out_rec + out_sel)

    # Case 55: .venv/ excluded from fileHashes, assetHashes, and dirHashes
    with tempfile.TemporaryDirectory(prefix="sfci-py-venv-") as td:
        r = Path(td)
        (r / ".venv" / "lib" / "site-packages").mkdir(parents=True)
        (r / ".venv" / "lib" / "site-packages" / "fake_dep.py").write_text("X = 1\n")
        (r / ".venv" / "lib" / "site-packages" / "data.txt").write_text("hello\n")
        (r / "test_v.py").write_text(
            "import sys\n"
            "from pathlib import Path\n"
            "sp = Path(__file__).resolve().parent / '.venv' / 'lib' / 'site-packages'\n"
            "sys.path.insert(0, str(sp))\n"
            "import fake_dep\n"
            "def test_uses_venv():\n"
            "    assert fake_dep.X == 1\n"
            "    assert (sp / 'data.txt').read_text().strip() == 'hello'\n"
        )
        _init_git(r)
        rc_rec, _, out_rec = run_action_entry(r, "record")
        g = json.loads((r / ".sfci" / "graph.json").read_text(encoding="utf-8"))
        all_keys = list(g["fileHashes"]) + list(g["assetHashes"]) + list(g["dirHashes"])
        leaked = [k for k in all_keys if ".venv" in k or "site-packages" in k]
        ok = rc_rec == 0 and len(leaked) == 0
        report(ok, "55. .venv/ and site-packages/ excluded from graph hashes", f"leaked={leaked}\n{out_rec}")

    # Case 56: 2-file Python isolation (per-file collection import scoping)
    with tempfile.TemporaryDirectory(prefix="sfci-py-2file-iso-") as td:
        r = Path(td)
        (r / "mod_a.py").write_text("CONST_A = 10\ndef get_a(): return CONST_A\n")
        (r / "mod_b.py").write_text("CONST_B = 20\ndef get_b(): return CONST_B\n")
        (r / "test_iso_a.py").write_text("import mod_a\ndef test_a(): assert mod_a.get_a() == 10\n")
        (r / "test_iso_b.py").write_text("import mod_b\ndef test_b(): assert mod_b.get_b() == 20\n")
        _init_git(r)
        rc_rec, _, out_rec = run_action_entry(r, "record")
        (r / "mod_a.py").write_text("CONST_A = 99\ndef get_a(): return CONST_A\n")
        gt_rc, gt_fail = run_pytest_ground_truth(r)
        rc_sel, outputs, out_sel = run_action_entry(r, "select")
        sel_fail = set(parse_pytest_failed(out_sel))
        ok = (
            rc_rec == 0
            and gt_rc != 0
            and rc_sel != 0
            and set(gt_fail) <= sel_fail
            and outputs.get("selected-tests") == "1"
            and outputs.get("skipped-tests") == "1"
        )
        report(ok, "56. 2-file Python isolation: mod_a constant edit skips test_iso_b.py", f"out={outputs}\n{out_sel}")

    # Case 57: Pure Python 0-selected exit-5 -> exit 0 + strace record
    with tempfile.TemporaryDirectory(prefix="sfci-py-exit5-") as td:
        r = Path(td)
        (r / "calc.py").write_text("def add(a, b):\n    return a + b\n")
        (r / "test_calc.py").write_text("import calc\ndef test_a(): assert calc.add(1, 2) == 3\ndef test_b(): assert calc.add(2, 3) == 5\n")
        _init_git(r)
        rc_rec, _, out_rec = run_action_entry(r, "record", disable_strace=False)
        (r / "calc.py").write_text("# comment only\ndef add(a, b):\n    return a + b\n")
        rc_sel, outputs, out_sel = run_action_entry(r, "select")
        ok = (
            rc_rec == 0
            and rc_sel == 0
            and outputs.get("total-tests") == "2"
            and outputs.get("selected-tests") == "0"
            and outputs.get("skipped-tests") == "2"
        )
        report(ok, "57. Python 0-selected exit-5 -> exit 0 + strace record", out_rec + out_sel)

    return failures


def run_standalone_python_council4_cases() -> int:
    """Run 16 isolated Council #4 regression cases (Cases 58-73) and return failure count."""
    import random

    failures = 0

    def report(ok: bool, label: str, detail: str = "") -> None:
        nonlocal failures
        if not ok:
            failures += 1
        status = "PASS" if ok else "FAIL"
        print(f"{status:10s} | council4         | {label}")
        if not ok and detail:
            print(detail[:500])

    # Case 58: 2-file Python cached import-time VALUE = default() + s.json + BOOT_ENV
    with tempfile.TemporaryDirectory(prefix="sfci-py-c4-58-") as td:
        r = Path(td)
        (r / "s.json").write_text(json.dumps({"v": 1}))
        (r / "defaults.py").write_text("def default_val():\n    return 10\n")
        (r / "shared_mod.py").write_text(
            "import json, os\n"
            "from pathlib import Path\n"
            "from defaults import default_val\n"
            "VALUE = default_val()\n"
            "DATA = json.loads((Path(__file__).resolve().parent / 's.json').read_text())['v']\n"
            "BOOT = os.environ.get('SFCI_C4_BOOT', 'dev')\n"
        )
        (r / "test_a.py").write_text(
            "import shared_mod\n"
            "def test_a(): assert shared_mod.VALUE == 10\n"
        )
        (r / "test_b.py").write_text(
            "import shared_mod\n"
            "def test_b_val(): assert shared_mod.VALUE == 10\n"
            "def test_b_data(): assert shared_mod.DATA == 1\n"
            "def test_b_boot(): assert shared_mod.BOOT == 'dev'\n"
        )
        _init_git(r)
        rc_rec, _, out_rec = run_action_entry(r, "record")
        # 1) Mutate defaults.default_val -> test_b_val must fail too
        (r / "defaults.py").write_text("def default_val():\n    return 99\n")
        _, gt1 = run_pytest_ground_truth(r)
        rc1, _, out1 = run_action_entry(r, "select")
        ok1 = rc1 != 0 and set(gt1) <= set(parse_pytest_failed(out1)) and any("test_b_val" in x for x in gt1)
        (r / "defaults.py").write_text("def default_val():\n    return 10\n")
        # 2) Mutate s.json -> test_b_data must fail
        (r / "s.json").write_text(json.dumps({"v": 2}))
        _, gt2 = run_pytest_ground_truth(r)
        rc2, _, out2 = run_action_entry(r, "select")
        ok2 = rc2 != 0 and set(gt2) <= set(parse_pytest_failed(out2)) and any("test_b_data" in x for x in gt2)
        (r / "s.json").write_text(json.dumps({"v": 1}))
        # 3) Mutate SFCI_C4_BOOT -> test_b_boot must fail
        _, gt3 = run_pytest_ground_truth(r, env_overrides={"SFCI_C4_BOOT": "prod"})
        rc3, _, out3 = run_action_entry(r, "select", env_overrides={"SFCI_C4_BOOT": "prod"})
        ok3 = rc3 != 0 and set(gt3) <= set(parse_pytest_failed(out3)) and any("test_b_boot" in x for x in gt3)
        report(rc_rec == 0 and ok1 and ok2 and ok3, "58. 2-file cached import-time VALUE=default() + s.json + BOOT_ENV", f"{ok1},{ok2},{ok3}\n{out_rec}{out1}{out2}{out3}")

    # Case 59: strace shared session fixture C/open IO propagated to 2nd consumer test
    with tempfile.TemporaryDirectory(prefix="sfci-py-c4-59-") as td:
        r = Path(td)
        (r / "cfg.txt").write_text("alpha")
        (r / "conftest.py").write_text(
            "import ctypes, pytest\n"
            "from pathlib import Path\n"
            "@pytest.fixture(scope='session')\n"
            "def c_cfg():\n"
            "    libc = ctypes.CDLL(None)\n"
            "    p = str(Path(__file__).resolve().parent / 'cfg.txt').encode()\n"
            "    fd = libc.open(p, 0)\n"
            "    buf = ctypes.create_string_buffer(32)\n"
            "    n = libc.read(fd, buf, 32)\n"
            "    libc.close(fd)\n"
            "    return buf.raw[:n].decode()\n"
        )
        (r / "test_s1.py").write_text("def test_first(c_cfg): assert c_cfg == 'alpha'\n")
        (r / "test_s2.py").write_text("def test_second(c_cfg): assert c_cfg == 'alpha'\n")
        _init_git(r)
        rc_rec, _, out_rec = run_action_entry(r, "record", disable_strace=False)
        (r / "cfg.txt").write_text("beta")
        _, gt = run_pytest_ground_truth(r)
        rc_sel, _, out_sel = run_action_entry(r, "select", disable_strace=False)
        sel_f = set(parse_pytest_failed(out_sel))
        ok = rc_rec == 0 and len(gt) == 2 and rc_sel != 0 and set(gt) <= sel_f
        report(ok, "59. strace shared session fixture C/open IO propagated to 2nd test", f"gt={gt} sel={sel_f}\n{out_rec}{out_sel}")

    # Case 60: strace monkeypatch.chdir() relative C/open path resolved cleanly
    with tempfile.TemporaryDirectory(prefix="sfci-py-c4-60-") as td:
        r = Path(td)
        (r / "sub").mkdir()
        (r / "sub" / "rel.txt").write_text("ok")
        (r / "test_chdir.py").write_text(
            "import ctypes\n"
            "from pathlib import Path\n"
            "def test_rel_c_open(monkeypatch):\n"
            "    monkeypatch.chdir(Path(__file__).resolve().parent / 'sub')\n"
            "    libc = ctypes.CDLL(None)\n"
            "    fd = libc.open(b'rel.txt', 0)\n"
            "    buf = ctypes.create_string_buffer(16)\n"
            "    n = libc.read(fd, buf, 16)\n"
            "    libc.close(fd)\n"
            "    assert buf.raw[:n].decode() == 'ok'\n"
            "def test_unrelated():\n"
            "    assert 1 == 1\n"
        )
        _init_git(r)
        rc_rec, _, out_rec = run_action_entry(r, "record", disable_strace=False)
        (r / "sub" / "rel.txt").write_text("bad")
        _, gt = run_pytest_ground_truth(r)
        rc_sel, outputs, out_sel = run_action_entry(r, "select", disable_strace=False)
        sel_f = set(parse_pytest_failed(out_sel))
        ok = rc_rec == 0 and bool(gt) and rc_sel != 0 and set(gt) <= sel_f and outputs.get("run-all") == "false"
        report(ok, "60. strace monkeypatch.chdir() relative C/open path resolved cleanly", f"out={outputs} gt={gt} sel={sel_f}\n{out_sel}")

    # Case 61: strace import-time C/open IO captured for importing tests
    with tempfile.TemporaryDirectory(prefix="sfci-py-c4-61-") as td:
        r = Path(td)
        (r / "boot.bin").write_text("v1")
        (r / "c_loader.py").write_text(
            "import ctypes\n"
            "from pathlib import Path\n"
            "def _read():\n"
            "    libc = ctypes.CDLL(None)\n"
            "    p = str(Path(__file__).resolve().parent / 'boot.bin').encode()\n"
            "    fd = libc.open(p, 0)\n"
            "    buf = ctypes.create_string_buffer(16)\n"
            "    n = libc.read(fd, buf, 16)\n"
            "    libc.close(fd)\n"
            "    return buf.raw[:n].decode()\n"
            "BOOT_VAL = _read()\n"
        )
        (r / "test_c1.py").write_text("import c_loader\ndef test_1(): assert c_loader.BOOT_VAL == 'v1'\n")
        (r / "test_c2.py").write_text("import c_loader\ndef test_2(): assert c_loader.BOOT_VAL == 'v1'\n")
        _init_git(r)
        rc_rec, _, out_rec = run_action_entry(r, "record", disable_strace=False)
        (r / "boot.bin").write_text("v2")
        _, gt = run_pytest_ground_truth(r)
        rc_sel, _, out_sel = run_action_entry(r, "select", disable_strace=False)
        sel_f = set(parse_pytest_failed(out_sel))
        ok = rc_rec == 0 and len(gt) == 2 and rc_sel != 0 and set(gt) <= sel_f
        report(ok, "61. strace import-time C/open IO captured for all importing tests", f"gt={gt} sel={sel_f}\n{out_sel}")

    # Case 62: functools.cached_property hit replay
    with tempfile.TemporaryDirectory(prefix="sfci-py-c4-62-") as td:
        r = Path(td)
        (r / "cp_mod.py").write_text(
            "import functools\n"
            "def compute_seed():\n"
            "    return 42\n"
            "class Holder:\n"
            "    @functools.cached_property\n"
            "    def val(self):\n"
            "        return compute_seed()\n"
            "HOLDER = Holder()\n"
        )
        (r / "test_cp.py").write_text(
            "from cp_mod import HOLDER\n"
            "def test_warm(): assert HOLDER.val == 42\n"
            "def test_hit(): assert HOLDER.val == 42\n"
        )
        _init_git(r)
        rc_rec, _, out_rec = run_action_entry(r, "record")
        (r / "cp_mod.py").write_text((r / "cp_mod.py").read_text().replace("return 42", "return 99"))
        _, gt = run_pytest_ground_truth(r)
        rc_sel, _, out_sel = run_action_entry(r, "select")
        sel_f = set(parse_pytest_failed(out_sel))
        ok = rc_rec == 0 and len(gt) == 2 and rc_sel != 0 and set(gt) <= sel_f
        report(ok, "62. functools.cached_property hit replay catches 2nd test", f"gt={gt} sel={sel_f}\n{out_sel}")

    # Case 63: Fixture name clobbering across modules
    with tempfile.TemporaryDirectory(prefix="sfci-py-c4-63-") as td:
        r = Path(td)
        (r / "helper_a.py").write_text("def val_a(): return 'A'\n")
        (r / "helper_b.py").write_text("def val_b(): return 'B'\n")
        (r / "test_fix_a.py").write_text(
            "import pytest, helper_a\n"
            "@pytest.fixture(scope='module')\n"
            "def db(): return helper_a.val_a()\n"
            "def test_a1(db): assert db == 'A'\n"
            "def test_a2(db): assert db == 'A'\n"
        )
        (r / "test_fix_b.py").write_text(
            "import pytest, helper_b\n"
            "@pytest.fixture(scope='module')\n"
            "def db(): return helper_b.val_b()\n"
            "def test_b1(db): assert db == 'B'\n"
            "def test_b2(db): assert db == 'B'\n"
        )
        _init_git(r)
        rc_rec, _, out_rec = run_action_entry(r, "record")
        (r / "helper_a.py").write_text("def val_a(): return 'A2'\n")
        _, gt = run_pytest_ground_truth(r)
        rc_sel, outputs, out_sel = run_action_entry(r, "select")
        sel_f = set(parse_pytest_failed(out_sel))
        ok = rc_rec == 0 and len(gt) == 2 and rc_sel != 0 and set(gt) <= sel_f and outputs.get("selected-tests") == "2"
        report(ok, "63. Fixture identity by id(fixturedef) prevents cross-module name clobber", f"out={outputs} gt={gt} sel={sel_f}\n{out_sel}")

    # Case 64: self._d and ClassDef state mutator across tests
    with tempfile.TemporaryDirectory(prefix="sfci-py-c4-64-") as td:
        r = Path(td)
        (r / "store.py").write_text(
            "def seed_val():\n"
            "    return 'v1'\n"
            "class Cache:\n"
            "    items = {}\n"
            "    def __init__(self):\n"
            "        self._d = {}\n"
            "    def put(self, k):\n"
            "        self._d[k] = seed_val()\n"
            "        Cache.items[k] = self._d[k]\n"
            "    def get(self, k):\n"
            "        return self._d.get(k)\n"
            "GLOBAL_CACHE = Cache()\n"
        )
        (r / "test_mut.py").write_text(
            "from store import GLOBAL_CACHE\n"
            "def test_write():\n"
            "    GLOBAL_CACHE.put('k')\n"
            "    assert GLOBAL_CACHE.get('k') == 'v1'\n"
            "def test_read():\n"
            "    assert GLOBAL_CACHE.get('k') == 'v1'\n"
        )
        _init_git(r)
        rc_rec, _, out_rec = run_action_entry(r, "record")
        (r / "store.py").write_text((r / "store.py").read_text().replace("'v1'", "'v2'"))
        _, gt = run_pytest_ground_truth(r)
        rc_sel, _, out_sel = run_action_entry(r, "select")
        sel_f = set(parse_pytest_failed(out_sel))
        ok = rc_rec == 0 and len(gt) == 2 and rc_sel != 0 and set(gt) <= sel_f
        report(ok, "64. self._d and ClassDef state mutator propagates edges to reader test", f"gt={gt} sel={sel_f}\n{out_sel}")

    # Case 65: Installed src/ package from site-packages (pip install .) marks unskippable
    with (
        tempfile.TemporaryDirectory(prefix="sfci-py-c4-65-") as td,
        tempfile.TemporaryDirectory(prefix="sfci-py-c4-sp-") as sp_td,
    ):
        r = Path(td)
        sp = Path(sp_td) / "site-packages"
        (r / "src" / "instpkg").mkdir(parents=True)
        (r / "src" / "instpkg" / "__init__.py").write_text("def greet(): return 'hi'\n")
        (sp / "instpkg").mkdir(parents=True)
        (sp / "instpkg" / "__init__.py").write_text("def greet(): return 'hi'\n")
        (r / "test_inst.py").write_text(
            "import sys\n"
            f"sys.path.insert(0, {str(sp)!r})\n"
            "import instpkg\n"
            "def test_greet(): assert instpkg.greet() == 'hi'\n"
        )
        _init_git(r)
        rc_rec, _, out_rec = run_action_entry(r, "record")
        g = json.loads((r / ".sfci" / "graph.json").read_text(encoding="utf-8")) if (r / ".sfci" / "graph.json").exists() else {}
        ok = rc_rec == 0 and bool(g.get("tests")) and g["tests"][0]["unskippable"] is True
        report(ok, "65. Installed src/ package in site-packages marks test unskippable", f"graph={g.get('tests')}\n{out_rec}")

    # Case 66: Python source-read-as-text (.py read as raw asset catches comment edit)
    with tempfile.TemporaryDirectory(prefix="sfci-py-c4-66-") as td:
        r = Path(td)
        (r / "mod.py").write_text("def f():\n    return 1\n")
        (r / "test_lint_style.py").write_text(
            "from pathlib import Path\n"
            "def test_no_todo():\n"
            "    txt = (Path(__file__).resolve().parent / 'mod.py').read_text()\n"
            "    assert 'TODO' not in txt\n"
            "def test_unrelated():\n"
            "    assert 1 == 1\n"
        )
        _init_git(r)
        rc_rec, _, out_rec = run_action_entry(r, "record")
        (r / "mod.py").write_text("# TODO fix\ndef f():\n    return 1\n")
        _, gt = run_pytest_ground_truth(r)
        rc_sel, outputs, out_sel = run_action_entry(r, "select")
        sel_f = set(parse_pytest_failed(out_sel))
        ok = rc_rec == 0 and bool(gt) and rc_sel != 0 and set(gt) <= sel_f
        report(ok, "66. Python source-read-as-text (.py raw asset catches comment edit)", f"out={outputs} gt={gt} sel={sel_f}\n{out_sel}")

    # Case 67: pytest.ini read-as-asset still fails open globally (run-all=true)
    with tempfile.TemporaryDirectory(prefix="sfci-py-c4-67-") as td:
        r = Path(td)
        (r / "pytest.ini").write_text("[pytest]\naddopts = -q\n")
        (r / "test_ini.py").write_text(
            "from pathlib import Path\n"
            "def test_reads_ini():\n"
            "    assert '[pytest]' in (Path(__file__).resolve().parent / 'pytest.ini').read_text()\n"
            "def test_other():\n"
            "    assert 1 == 1\n"
        )
        _init_git(r)
        rc_rec, _, out_rec = run_action_entry(r, "record")
        (r / "pytest.ini").write_text("[pytest]\naddopts = -q --strict-markers\n")
        rc_sel, outputs, out_sel = run_action_entry(r, "select")
        ok = rc_rec == 0 and rc_sel == 0 and outputs.get("run-all") == "true" and outputs.get("selected-tests") == "2"
        report(ok, "67. pytest.ini read-as-asset still fails open globally (run-all=true)", f"out={outputs}\n{out_sel}")

    # Case 68: Tracked src/tool/venv/core.py never filtered out of git diff
    with tempfile.TemporaryDirectory(prefix="sfci-py-c4-68-") as td:
        r = Path(td)
        (r / "src" / "tool" / "venv").mkdir(parents=True)
        (r / "src" / "tool" / "__init__.py").write_text("")
        (r / "src" / "tool" / "venv" / "__init__.py").write_text("")
        (r / "src" / "tool" / "venv" / "core.py").write_text("def version(): return 1\n")
        (r / "test_venv_pkg.py").write_text(
            "import sys\n"
            "from pathlib import Path\n"
            "sys.path.insert(0, str(Path(__file__).resolve().parent / 'src'))\n"
            "from tool.venv.core import version\n"
            "def test_ver(): assert version() == 1\n"
        )
        _init_git(r)
        rc_rec, _, out_rec = run_action_entry(r, "record")
        (r / "src" / "tool" / "venv" / "core.py").write_text("def version(): return 2\n")
        _, gt = run_pytest_ground_truth(r)
        rc_sel, _, out_sel = run_action_entry(r, "select")
        sel_f = set(parse_pytest_failed(out_sel))
        ok = rc_rec == 0 and bool(gt) and rc_sel != 0 and set(gt) <= sel_f
        report(ok, "68. Tracked src/tool/venv/core.py never filtered out of git diff", f"gt={gt} sel={sel_f}\n{out_sel}")

    # Case 69: DB_URL + multiline PRIVATE_PEM_KEY scrubbed from graph.json
    with tempfile.TemporaryDirectory(prefix="sfci-py-c4-69-") as td:
        r = Path(td)
        db_url = "postgres://admin:superpass99@db.internal:5432/prod"
        pem_val = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcw\n-----END PRIVATE KEY-----"
        (r / "test_secrets.py").write_text(
            "import os, pytest\n"
            "@pytest.mark.parametrize('u', [os.environ.get('DB_URL', ''), os.environ.get('PRIVATE_PEM_KEY', '')])\n"
            "def test_s(u): assert len(u) > 0\n"
        )
        _init_git(r)
        rc_rec, _, out_rec = run_action_entry(
            r, "record", env_overrides={"DB_URL": db_url, "PRIVATE_PEM_KEY": pem_val}
        )
        raw = (r / ".sfci" / "graph.json").read_text(encoding="utf-8") if (r / ".sfci" / "graph.json").exists() else ""
        ok = (
            rc_rec == 0
            and bool(raw)
            and "superpass99" not in raw
            and "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcw" not in raw
        )
        report(ok, "69. DB_URL + multiline PRIVATE_PEM_KEY scrubbed from graph.json", out_rec)

    # Case 70: POSTGRES_PASSWORD=postgres benign collision skips cache save without crashing
    with tempfile.TemporaryDirectory(prefix="sfci-py-c4-70-") as td:
        r = Path(td)
        (r / "postgres.py").write_text("def ping(): return 'ok'\n")
        (r / "test_pg.py").write_text("import postgres\ndef test_ping(): assert postgres.ping() == 'ok'\n")
        _init_git(r)
        rc_rec, outputs, out_rec = run_action_entry(
            r,
            "record",
            env_overrides={
                "POSTGRES_PASSWORD": "postgres",
                "GITHUB_EVENT_NAME": "push",
                "GITHUB_REF": "refs/heads/main",
            },
        )
        ok = (
            rc_rec == 0
            and outputs.get("should-save-cache") == "false"
            and not (r / ".sfci" / "graph.json").exists()
        )
        report(ok, "70. POSTGRES_PASSWORD=postgres benign collision skips cache save (exit 0)", f"out={outputs}\n{out_rec}")

    # Case 71: Dirty working tree tracked file refuses should-save-cache=true
    with tempfile.TemporaryDirectory(prefix="sfci-py-c4-71-") as td:
        r = Path(td)
        (r / "calc.py").write_text("def f(): return 1\n")
        (r / "test_c.py").write_text("import calc\ndef test_f(): assert calc.f() == 1\n")
        _init_git(r)
        # Dirty tracked file without committing
        (r / "calc.py").write_text("# dirty local edit\ndef f(): return 1\n")
        rc_rec, outputs, out_rec = run_action_entry(
            r,
            "record",
            env_overrides={
                "GITHUB_EVENT_NAME": "push",
                "GITHUB_REF": "refs/heads/main",
            },
        )
        ok = rc_rec == 0 and outputs.get("should-save-cache") == "false"
        report(ok, "71. Dirty working tree tracked file sets should-save-cache=false", f"out={outputs}\n{out_rec}")

    # Case 72: Stripped envSnapshot: {} rejected by graph cross-ref integrity (fails open)
    with tempfile.TemporaryDirectory(prefix="sfci-py-c4-72-") as td:
        r = Path(td)
        (r / "test_env_xref.py").write_text(
            "import os\n"
            "def test_e(): assert os.environ.get('MY_FLAG', 'a') == 'a'\n"
            "def test_other(): assert 1 == 1\n"
        )
        _init_git(r)
        rc_rec, _, out_rec = run_action_entry(r, "record")
        gp = r / ".sfci" / "graph.json"
        g = json.loads(gp.read_text(encoding="utf-8"))
        g["envSnapshot"] = {}
        gp.write_text(json.dumps(g, indent=2), encoding="utf-8")
        rc_sel, outputs, out_sel = run_action_entry(r, "select")
        ok = rc_rec == 0 and rc_sel == 0 and outputs.get("run-all") == "true"
        report(ok, "72. Stripped envSnapshot: {} rejected by cross-ref integrity (run-all=true)", f"out={outputs}\n{out_sel}")

    # Case 73: Fast 10-trial randomized differential mutation test (0 misses)
    with tempfile.TemporaryDirectory(prefix="sfci-py-c4-73-") as td:
        r = Path(td)
        (r / "ops.py").write_text(
            "BASE = 1\n"
            + "\n".join(f"def op_{i}(x):\n    return x + {i} + BASE\n" for i in range(6))
        )
        (r / "data.json").write_text(json.dumps({"k": 5}))
        (r / "test_ops.py").write_text(
            "import json, os, ops\n"
            "from pathlib import Path\n"
            + "\n".join(f"def test_op_{i}(): assert ops.op_{i}(10) == {11 + i}\n" for i in range(6))
            + "def test_json(): assert json.loads((Path(__file__).resolve().parent / 'data.json').read_text())['k'] == 5\n"
            + "def test_env(): assert os.environ.get('SFCI_RAND_MODE', 'ok') == 'ok'\n"
        )
        _init_git(r)
        rc_rec, _, out_rec = run_action_entry(r, "record")
        orig_ops = (r / "ops.py").read_text()
        orig_json = (r / "data.json").read_text()
        rng = random.Random(42)
        rand_misses = 0
        for trial in range(10):
            (r / "ops.py").write_text(orig_ops)
            (r / "data.json").write_text(orig_json)
            env_ov = None
            kind = rng.choice(["fn", "const", "json", "env"])
            if kind == "fn":
                idx = rng.randrange(6)
                (r / "ops.py").write_text(orig_ops.replace(f"return x + {idx} + BASE", f"return x + {idx + 99} + BASE"))
            elif kind == "const":
                (r / "ops.py").write_text(orig_ops.replace("BASE = 1", "BASE = 99"))
            elif kind == "json":
                (r / "data.json").write_text(json.dumps({"k": 99}))
            else:
                env_ov = {"SFCI_RAND_MODE": "broken"}
            gt_rc, gt_f = run_pytest_ground_truth(r, env_overrides=env_ov)
            rc_s, _, out_s = run_action_entry(r, "select", env_overrides=env_ov)
            sel_f = set(parse_pytest_failed(out_s))
            if gt_rc == 0 or not gt_f or rc_s == 0 or not (set(gt_f) <= sel_f):
                rand_misses += 1
        report(rc_rec == 0 and rand_misses == 0, "73. 10-trial randomized differential mutation test (0 misses)", f"rand_misses={rand_misses}\n{out_rec}")

    # Case 74: Per-PID strace_tracer multi-PID interleaved scope stack & fork inheritance
    with tempfile.TemporaryDirectory(prefix="sfci-py-c4-74-") as td:
        r = Path(td)
        (r / "data").mkdir(parents=True)
        for fname in ("a.json", "a_child.json", "b.json", "b2.json", "forked.json"):
            (r / "data" / fname).write_text("{}\n")
        py_adapter_dir = str(SFCI_ROOT / "src" / "adapters" / "python")
        if py_adapter_dir not in sys.path:
            sys.path.insert(0, py_adapter_dir)
        from sfci_py.strace_tracer import parse_strace_per_scope

        log_text = "\n".join(
            [
                '[pid 100] newfstatat(AT_FDCWD, "/__sfci_scope_push__/gw0:test:0", 0x0, AT_SYMLINK_NOFOLLOW) = -1 ENOENT',
                '[pid 200] newfstatat(AT_FDCWD, "/__sfci_scope_push__/gw1:test:0", 0x0, AT_SYMLINK_NOFOLLOW) = -1 ENOENT',
                '[pid 100] openat(AT_FDCWD, "data/a.json", O_RDONLY) = 3',
                '[pid 100] clone(child_stack=0x7f, flags=CLONE_VM|CLONE_THREAD) = 101',
                '[pid 200] openat(AT_FDCWD, "data/b.json", O_RDONLY) = 4',
                '[pid 101] openat(AT_FDCWD, "data/a_child.json", O_RDONLY) = 5',
                '[pid 100] newfstatat(AT_FDCWD, "/__sfci_scope_pop__/gw0:test:0", 0x0, AT_SYMLINK_NOFOLLOW) = -1 ENOENT',
                '[pid 200] openat(AT_FDCWD, "data/b2.json", O_RDONLY) = 6',
                '[pid 200] newfstatat(AT_FDCWD, "/__sfci_scope_pop__/gw1:test:0", 0x0, AT_SYMLINK_NOFOLLOW) = -1 ENOENT',
                '[pid 100] newfstatat(AT_FDCWD, "/__sfci_scope_push__/gw0:test:1", 0x0, AT_SYMLINK_NOFOLLOW) = -1 ENOENT',
                '[pid 100] fork() = 102',
                '[pid 102] openat(AT_FDCWD, "data/forked.json", O_RDONLY) = 7',
                '[pid 100] newfstatat(AT_FDCWD, "/__sfci_scope_pop__/gw0:test:1", 0x0, AT_SYMLINK_NOFOLLOW) = -1 ENOENT',
            ]
        )
        scopes = parse_strace_per_scope(log_text, r, r)
        s_a0 = scopes.get("gw0:test:0", {})
        s_b0 = scopes.get("gw1:test:0", {})
        s_a1 = scopes.get("gw0:test:1", {})
        ok = (
            s_a0.get("assets") == ["data/a.json", "data/a_child.json"]
            and s_a0.get("unskippable") is False
            and s_b0.get("assets") == ["data/b.json", "data/b2.json"]
            and s_b0.get("unskippable") is False
            and s_a1.get("assets") == ["data/forked.json"]
            and s_a1.get("unskippable") is True
        )
        report(
            ok,
            "74. Per-PID strace_tracer multi-PID interleaved scope stack & fork inheritance",
            f"scopes={scopes}",
        )

    # Case 75: Multi-threaded Python test doing C-level file IO under strace
    with tempfile.TemporaryDirectory(prefix="sfci-py-c4-75-") as td:
        r = Path(td)
        (r / "data").mkdir(parents=True)
        db_p = r / "data" / "mt.db"
        con = sqlite3.connect(db_p)
        con.execute("CREATE TABLE kv (k TEXT PRIMARY KEY, v TEXT)")
        con.execute("INSERT INTO kv VALUES ('state', 'v1')")
        con.commit()
        con.close()
        (r / "test_mt_strace.py").write_text(
            "import sqlite3, threading\n"
            "from pathlib import Path\n"
            "\n"
            "def test_threaded_c_io():\n"
            "    res = {}\n"
            "    def worker():\n"
            "        con = sqlite3.connect(Path(__file__).resolve().parent / 'data' / 'mt.db')\n"
            "        res['v'] = con.execute(\"SELECT v FROM kv WHERE k='state'\").fetchone()[0]\n"
            "        con.close()\n"
            "    t = threading.Thread(target=worker)\n"
            "    t.start()\n"
            "    t.join()\n"
            "    assert res['v'] == 'v1'\n"
            "\n"
            "def test_unrelated():\n"
            "    assert 1 + 1 == 2\n"
        )
        _init_git(r)
        rc_rec, _, out_rec = run_action_entry(r, "record")
        con = sqlite3.connect(db_p)
        con.execute("UPDATE kv SET v = 'v2' WHERE k = 'state'")
        con.commit()
        con.close()
        gt_rc, gt = run_pytest_ground_truth(r)
        rc_sel, outputs, out_sel = run_action_entry(r, "select")
        sel_f = set(parse_pytest_failed(out_sel))
        ok = (
            rc_rec == 0
            and gt_rc != 0
            and bool(gt)
            and rc_sel != 0
            and set(gt) <= sel_f
            and outputs.get("selected-tests") == "1"
        )
        report(
            ok,
            "75. Multi-threaded Python test C-level sqlite3 IO under strace caught cleanly",
            f"out={outputs} gt={gt} sel={sel_f}\n{out_rec}\n{out_sel}",
        )

    # Case 76: pytest-xdist sharded worker record + controller merge (+ live -n 2 if available)
    with tempfile.TemporaryDirectory(prefix="sfci-py-c4-76-") as td:
        r = Path(td)
        (r / "calc.py").write_text(
            "def fn_a():\n    return 10\n\ndef fn_b():\n    return 20\n"
        )
        (r / "test_a.py").write_text("import calc\ndef test_a(): assert calc.fn_a() == 10\n")
        (r / "test_b.py").write_text("import calc\ndef test_b(): assert calc.fn_b() == 20\n")
        _init_git(r)

        py_adapter_dir = str(SFCI_ROOT / "src" / "adapters" / "python")
        graph_p = r / ".sfci" / "graph.json"
        shard_dir = Path(f"{graph_p}.shards")
        mm_p = r / ".sfci" / "markers.json"

        env_base = dict(os.environ)
        env_base["PYTHONDONTWRITEBYTECODE"] = "1"
        env_base["PYTHONPATH"] = f"{py_adapter_dir}{os.pathsep}{env_base.get('PYTHONPATH', '')}".rstrip(os.pathsep)
        env_base["SFCI_HMAC_KEY"] = GAUNTLET_HMAC_KEY
        env_base["SFCI_STRACE_MARKERS"] = "1"
        env_base["SFCI_INPUT_PYTEST_ARGS"] = "-q --tb=no"

        env_w0 = dict(env_base, PYTEST_XDIST_WORKER="gw0")
        env_w1 = dict(env_base, PYTEST_XDIST_WORKER="gw1")
        p0 = subprocess.run(
            [PY_BIN, "-m", "pytest", "-q", "-p", "sfci_py.pytest_sfci", f"--sfci-record={graph_p}", "test_a.py"],
            cwd=str(r),
            env=env_w0,
            capture_output=True,
            text=True,
        )
        p1 = subprocess.run(
            [PY_BIN, "-m", "pytest", "-q", "-p", "sfci_py.pytest_sfci", f"--sfci-record={graph_p}", "test_b.py"],
            cwd=str(r),
            env=env_w1,
            capture_output=True,
            text=True,
        )
        shards_ok = (
            p0.returncode == 0
            and p1.returncode == 0
            and not graph_p.exists()
            and (shard_dir / "worker-gw0.json").is_file()
            and (shard_dir / "worker-gw1.json").is_file()
        )
        pm = subprocess.run(
            [
                PY_BIN,
                "-c",
                (
                    "import sys; from pathlib import Path; "
                    "from sfci_py.pytest_sfci import merge_xdist_shards; "
                    "merge_xdist_shards(Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3]), Path(sys.argv[3]), Path(sys.argv[4]))"
                ),
                str(shard_dir),
                str(graph_p),
                str(r),
                str(mm_p),
            ],
            cwd=str(r),
            env=env_base,
            capture_output=True,
            text=True,
        ) if shards_ok else None
        merged_graph = json.loads(graph_p.read_text(encoding="utf-8")) if graph_p.is_file() else {}
        merged_mm = json.loads(mm_p.read_text(encoding="utf-8")) if mm_p.is_file() else {}
        merge_ok = (
            shards_ok
            and pm is not None
            and pm.returncode == 0
            and graph_p.is_file()
            and not shard_dir.exists()
            and len(merged_graph.get("tests", [])) == 2
            and any(k.startswith("gw0:") for k in merged_mm.get("tests", {}))
            and any(k.startswith("gw1:") for k in merged_mm.get("tests", {}))
        )

        # Mutate fn_a, verify ground truth fails and real action-entry select catches it while skipping test_b
        (r / "calc.py").write_text("def fn_a():\n    return 999\n\ndef fn_b():\n    return 20\n")
        gt_rc, gt = run_pytest_ground_truth(r)
        rc_sel, outputs, out_sel = run_action_entry(r, "select")
        sel_f = set(parse_pytest_failed(out_sel))

        # Optional live pytest -n 2 check if pytest-xdist is installed in PY_BIN
        xdist_live_ok = True
        has_xdist = subprocess.run([PY_BIN, "-c", "import xdist"], capture_output=True).returncode == 0
        if has_xdist:
            (r / "calc.py").write_text("def fn_a():\n    return 10\n\ndef fn_b():\n    return 20\n")
            graph_p.unlink(missing_ok=True)
            px = subprocess.run(
                [PY_BIN, "-m", "pytest", "-q", "-n", "2", "-p", "sfci_py.pytest_sfci", f"--sfci-record={graph_p}"],
                cwd=str(r),
                env=env_base,
                capture_output=True,
                text=True,
            )
            xdist_live_ok = px.returncode == 0 and graph_p.is_file() and not shard_dir.exists()

        ok = (
            merge_ok
            and xdist_live_ok
            and gt_rc != 0
            and bool(gt)
            and rc_sel != 0
            and set(gt) <= sel_f
            and outputs.get("selected-tests") == "1"
        )
        report(
            ok,
            "76. pytest-xdist sharded worker record + controller merge + selective catch",
            f"shards_ok={shards_ok} merge_ok={merge_ok} xdist_live_ok={xdist_live_ok} out={outputs} gt={gt} sel={sel_f}\n{p0.stdout}{p0.stderr}\n{p1.stdout}{p1.stderr}\n{out_sel}",
        )

    # Cases 77-78: a module-level pool started by one test does another test's C-level file IO
    pool_setups = (
        ("77. Reused ThreadPoolExecutor", "ThreadPoolExecutor(max_workers=1)"),
        (
            "78. Reused ProcessPoolExecutor",
            "ProcessPoolExecutor(max_workers=1, mp_context=multiprocessing.get_context('fork'))",
        ),
    )
    for label, pool_expr in pool_setups:
        with tempfile.TemporaryDirectory(prefix="sfci-py-c4-pool-") as td:
            r = Path(td)
            (r / "data").mkdir()
            db_p = r / "data" / "kv.dat"

            def write_state(value: str) -> None:
                con = sqlite3.connect(db_p)
                con.execute("CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT)")
                con.execute("INSERT OR REPLACE INTO kv VALUES ('state', ?)", (value,))
                con.commit()
                con.close()

            write_state("v1")
            (r / "test_pool.py").write_text(
                "import multiprocessing, sqlite3\n"
                "from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor\n"
                "\n"
                f"POOL = {pool_expr}\n"
                "\n"
                "def read_state():\n"
                "    con = sqlite3.connect(':memory:')\n"
                "    con.execute(\"ATTACH 'data/kv.dat' AS d\")\n"
                "    val = con.execute(\"SELECT v FROM d.kv WHERE k = 'state'\").fetchone()[0]\n"
                "    con.close()\n"
                "    return val\n"
                "\n"
                "def test_warm():\n"
                "    assert POOL.submit(abs, -1).result() == 1\n"
                "\n"
                "def test_db():\n"
                "    assert POOL.submit(read_state).result() == 'v1'\n"
                "\n"
                "def test_unrelated():\n"
                "    assert 1 + 1 == 2\n"
            )
            _init_git(r)
            rc_rec, _, out_rec = run_action_entry(r, "record")
            write_state("v2")
            gt_rc, gt = run_pytest_ground_truth(r)
            rc_sel, outputs, out_sel = run_action_entry(r, "select")
            sel_f = set(parse_pytest_failed(out_sel))
            report(
                rc_rec == 0
                and gt_rc != 0
                and gt == ["test_pool.py::test_db"]
                and rc_sel != 0
                and set(gt) <= sel_f
                and outputs.get("run-all") != "true"
                and int(outputs.get("selected-tests") or 3) < 3,
                f"{label} C-level IO attributed to the live test",
                f"out={outputs} gt={gt} sel={sel_f}\n{out_rec}\n{out_sel}",
            )

    # Case 79: strace logs a child's syscalls BEFORE the parent's `<... clone resumed>` line
    with tempfile.TemporaryDirectory(prefix="sfci-py-c4-79-") as td:
        r = Path(td).resolve()
        (r / "sub" / "deep").mkdir(parents=True)
        push = '100 newfstatat(AT_FDCWD, "/__sfci_scope_push__/{}", 0x0, AT_SYMLINK_NOFOLLOW) = -1 ENOENT'
        pop = '100 newfstatat(AT_FDCWD, "/__sfci_scope_pop__/{}", 0x0, AT_SYMLINK_NOFOLLOW) = -1 ENOENT'
        scopes = parse_strace_per_scope(
            "\n".join(
                [
                    '100 chdir("sub") = 0',
                    push.format("thread"),
                    "100 clone3({flags=CLONE_VM|CLONE_FS|CLONE_THREAD, exit_signal=0} <unfinished ...>",
                    '101 openat(AT_FDCWD, "early_thread.dat", O_RDONLY) = 3',
                    "100 <... clone3 resumed> => {parent_tid=[101]}, 88) = 101",
                    pop.format("thread"),
                    push.format("fork"),
                    "101 clone(child_stack=NULL, flags=CLONE_CHILD_SETTID|SIGCHLD <unfinished ...>",
                    '102 openat(AT_FDCWD, "early_fork.dat", O_RDONLY) = 3',
                    '102 chdir("deep") = 0',
                    "101 <... clone resumed>, child_tidptr=0x7f) = 102",
                    '102 openat(AT_FDCWD, "late_fork.dat", O_RDONLY) = 3',
                    pop.format("fork"),
                    '100 chdir("deep") = 0',
                    push.format("reused"),
                    '101 openat(AT_FDCWD, "reused_thread.dat", O_RDONLY) = 3',
                    pop.format("reused"),
                    '101 openat(AT_FDCWD, "between_tests.dat", O_RDONLY) = 3',
                ]
            ),
            r,
            r,
        )
        got = {k: (v["assets"], v["unskippable"]) for k, v in scopes.items()}
        want = {
            "thread": (["sub/early_thread.dat"], False),
            "fork": (["sub/deep/late_fork.dat", "sub/early_fork.dat"], True),
            "reused": (["sub/deep/reused_thread.dat"], False),
        }
        report(got == want, "79. Child IO logged before the parent's clone resumes keeps its scope and cwd", f"got={got}")

    # Case 80: xdist worker shards never hold a secret-bearing parametrized test ID in plaintext
    with tempfile.TemporaryDirectory(prefix="sfci-py-c4-80-") as td:
        r = Path(td)
        secret = "gauntlet-s3cr3t-value"
        collision = "postgres_driver"
        (r / "calc.py").write_text("def fn_a():\n    return 10\n\ndef fn_b():\n    return 20\n")
        (r / f"{collision}.py").write_text("def ping():\n    return 1\n")
        (r / "test_secret.py").write_text(
            "import os, pytest, calc\n"
            "@pytest.mark.parametrize('tok', [os.environ.get('MY_API_TOKEN', 'unset')])\n"
            "def test_tok(tok):\n    assert calc.fn_a() == 10\n"
        )
        (r / "test_plain.py").write_text("import calc\ndef test_b():\n    assert calc.fn_b() == 20\n")
        (r / "test_collide.py").write_text(
            f"import {collision}\ndef test_c():\n    assert {collision}.ping() == 1\n"
        )
        _init_git(r)
        graph_p = r / ".sfci" / "graph.json"
        shard_dir = Path(f"{graph_p}.shards")
        env_ov = {"MY_API_TOKEN": secret}

        def run_worker(worker: str, files: list[str], env_extra: dict[str, str]) -> subprocess.CompletedProcess:
            env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", PYTEST_XDIST_WORKER=worker, SFCI_STRACE_MARKERS="1")
            env["PYTHONPATH"] = str(SFCI_ROOT / "src" / "adapters" / "python")
            env["SFCI_HMAC_KEY"] = GAUNTLET_HMAC_KEY
            env["SFCI_INPUT_PYTEST_ARGS"] = "-q --tb=no"
            env.update(env_extra)
            return subprocess.run(
                [PY_BIN, "-m", "pytest", "-q", "-p", "sfci_py.pytest_sfci", f"--sfci-record={graph_p}", *files],
                cwd=str(r),
                env=env,
                capture_output=True,
                text=True,
            )

        p0 = run_worker("gw0", ["test_secret.py", "test_plain.py"], env_ov)
        shard0 = shard_dir / "worker-gw0.json"
        shard_text = shard0.read_text(encoding="utf-8") if shard0.is_file() else ""
        shard = json.loads(shard_text) if shard_text else {}
        by_file = {t["file"]: t for t in shard.get("recordedTests", [])}
        scrubbed_ok = (
            p0.returncode == 0
            and secret not in shard_text
            and by_file.get("test_secret.py", {}).get("unskippable") is True
            and by_file.get("test_plain.py", {}).get("unskippable") is False
            and by_file["test_secret.py"]["id"] in shard["straceMarkers"]["tests"].values()
        )

        # A value scrubbing cannot remove (a module path) drops the shard, including a stale one
        shard1 = shard_dir / "worker-gw1.json"
        shard1.parent.mkdir(parents=True, exist_ok=True)
        shard1.write_text("{}")
        p1 = run_worker("gw1", ["test_collide.py"], {"DB_PASSWORD": collision})
        dropped_ok = (
            p1.returncode == 0
            and not list(shard_dir.glob("worker-gw1*"))
            and "DB_PASSWORD" in p1.stderr
            and "skipping shard write" in p1.stderr
        )

        # The merged graph still catches a bug behind the redacted test through the shipping path
        env_merge = dict(
            os.environ, **env_ov, SFCI_HMAC_KEY=GAUNTLET_HMAC_KEY, SFCI_INPUT_PYTEST_ARGS="-q --tb=no"
        )
        env_merge["PYTHONPATH"] = str(SFCI_ROOT / "src" / "adapters" / "python")
        pm = subprocess.run(
            [
                PY_BIN,
                "-c",
                "import sys; from pathlib import Path; from sfci_py.pytest_sfci import merge_xdist_shards; "
                "r = Path(sys.argv[3]); merge_xdist_shards(Path(sys.argv[1]), Path(sys.argv[2]), r, r)",
                str(shard_dir),
                str(graph_p),
                str(r),
            ],
            env=env_merge,
            capture_output=True,
            text=True,
        )
        graph_text = graph_p.read_text(encoding="utf-8") if graph_p.is_file() else secret
        (r / "calc.py").write_text("def fn_a():\n    return 999\n\ndef fn_b():\n    return 20\n")
        gt_rc, gt = run_pytest_ground_truth(r, env_overrides=env_ov)
        rc_sel, outputs, out_sel = run_action_entry(r, "select", env_overrides=env_ov)
        sel_f = set(parse_pytest_failed(out_sel))
        report(
            scrubbed_ok
            and dropped_ok
            and pm.returncode == 0
            and secret not in graph_text
            and gt_rc != 0
            and bool(gt)
            and rc_sel != 0
            and set(gt) <= sel_f
            and outputs.get("run-all") != "true",
            "80. xdist worker shard scrubs secret test IDs and drops unscrubbable shards",
            f"scrubbed_ok={scrubbed_ok} dropped_ok={dropped_ok} out={outputs} gt={gt} sel={sel_f}\n"
            f"{p0.stdout}{p0.stderr}\n{p1.stdout}{p1.stderr}\n{pm.stderr}",
        )

    # Case 81: in-process loopback server is hermetic (skippable) but its
    # repo asset is still tracked, so a data change is caught.
    with tempfile.TemporaryDirectory(prefix="sfci-py-c4-81-") as td:
        r = Path(td)
        (r / "app").mkdir()
        (r / "app" / "__init__.py").write_text("")
        (r / "app" / "data.txt").write_text("v1")
        (r / "app" / "pure.py").write_text("def add(a, b):\n    return a + b\n")
        (r / "test_local.py").write_text(
            "import http.server, threading, urllib.request\n"
            "from pathlib import Path\n"
            "import pytest\n"
            "from app.pure import add\n"
            "DATA = Path(__file__).resolve().parent / 'app' / 'data.txt'\n"
            "class H(http.server.BaseHTTPRequestHandler):\n"
            "    def do_GET(self):\n"
            "        body = DATA.read_text().encode()\n"
            "        self.send_response(200)\n"
            "        self.send_header('Content-Length', str(len(body)))\n"
            "        self.end_headers()\n"
            "        self.wfile.write(body)\n"
            "    def log_message(self, *args):\n"
            "        pass\n"
            "@pytest.fixture(scope='module')\n"
            "def srv():\n"
            "    server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), H)\n"
            "    t = threading.Thread(target=server.serve_forever, daemon=True)\n"
            "    t.start()\n"
            "    yield server.server_address[1]\n"
            "    server.shutdown()\n"
            "def test_local(srv):\n"
            "    body = urllib.request.urlopen(f'http://127.0.0.1:{srv}/', timeout=5).read().decode()\n"
            "    assert body == 'v1'\n"
            "def test_pure():\n"
            "    assert add(1, 1) == 2\n"
        )
        _init_git(r)
        rc_rec, _, out_rec = run_action_entry(r, "record")
        graph81 = json.loads((r / ".sfci" / "graph.json").read_text(encoding="utf-8"))
        by_id81 = {t["id"]: t for t in graph81["tests"]}
        local_rec = by_id81.get("test_local.py::test_local", {})
        hermetic_ok = rc_rec == 0 and local_rec.get("unskippable") is False
        (r / "app" / "pure.py").write_text("def add(a, b):\n    # benign comment\n    return a + b\n")
        rc_gt0, gt0 = run_pytest_ground_truth(r)
        rc_sel0, out0, out_sel0 = run_action_entry(r, "select")
        skip_ok = rc_gt0 == 0 and rc_sel0 == 0 and out0.get("selected-tests") == "0"
        (r / "app" / "pure.py").write_text("def add(a, b):\n    return a + b\n")
        (r / "app" / "data.txt").write_text("v2")
        rc_gt, gt = run_pytest_ground_truth(r)
        rc_sel, out1, out_sel1 = run_action_entry(r, "select")
        sel_f = set(parse_pytest_failed(out_sel1))
        catch_ok = rc_gt != 0 and bool(gt) and rc_sel != 0 and set(gt) <= sel_f
        report(
            hermetic_ok and skip_ok and catch_ok,
            "81. In-process loopback server test is skippable yet its repo asset change is caught",
            f"hermetic={hermetic_ok} rec={local_rec} skip_ok={skip_ok} out0={out0} gt={gt} sel={sel_f}\n"
            f"{out_rec}\n{out_sel0}\n{out_sel1}",
        )

    # Case 82: a loopback server bound OUTSIDE the traced process (here by
    # this gauntlet process) is external and must stay unskippable.
    with tempfile.TemporaryDirectory(prefix="sfci-py-c4-82-") as td:
        r = Path(td)
        state82 = {"body": b"ext-v1"}
        class H82(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                body = state82["body"]
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            def log_message(self, *args):
                pass
        srv82 = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H82)
        threading.Thread(target=srv82.serve_forever, daemon=True).start()
        port82 = srv82.server_address[1]
        try:
            (r / "test_ext.py").write_text(
                "import urllib.request\n"
                f"URL = 'http://127.0.0.1:{port82}/'\n"
                "def test_ext():\n"
                "    assert urllib.request.urlopen(URL, timeout=5).read().decode() == 'ext-v1'\n"
            )
            _init_git(r)
            rc_rec, _, out_rec = run_action_entry(r, "record")
            graph82 = json.loads((r / ".sfci" / "graph.json").read_text(encoding="utf-8"))
            rec82 = graph82["tests"][0] if graph82["tests"] else {}
            flagged_ok = rc_rec == 0 and rec82.get("unskippable") is True
            state82["body"] = b"ext-v2"
            rc_gt, gt = run_pytest_ground_truth(r)
            rc_sel, _, out_sel = run_action_entry(r, "select")
            sel_f = set(parse_pytest_failed(out_sel))
            catch_ok = rc_gt != 0 and bool(gt) and rc_sel != 0 and set(gt) <= sel_f
            report(
                flagged_ok and catch_ok,
                "82. External loopback server (bound outside the trace) stays unskippable and is caught",
                f"flagged={flagged_ok} rec={rec82} gt={gt} sel={sel_f}\n{out_rec}\n{out_sel}",
            )
        finally:
            srv82.shutdown()

    # Case 83: one directory's conftest full-env import taints only its own
    # tests, never a sibling directory's tests.
    with tempfile.TemporaryDirectory(prefix="sfci-py-c4-83-") as td:
        r = Path(td)
        (r / "app").mkdir()
        (r / "app" / "__init__.py").write_text("")
        (r / "app" / "util.py").write_text("def fn():\n    return 10\n")
        (r / "a").mkdir()
        (r / "a" / "conftest.py").write_text(
            "import os\n"
            "import pytest\n"
            "_SNAPSHOT = dict(os.environ)\n"
            "@pytest.fixture\n"
            "def aval():\n"
            "    from app.util import fn\n"
            "    return fn()\n"
        )
        (r / "a" / "test_a.py").write_text("def test_a(aval):\n    assert aval == 10\n")
        (r / "b").mkdir()
        (r / "b" / "conftest.py").write_text(
            "import pytest\n"
            "@pytest.fixture\n"
            "def bval():\n"
            "    from app.util import fn\n"
            "    return fn()\n"
        )
        (r / "b" / "test_b.py").write_text("def test_b(bval):\n    assert bval == 10\n")
        _init_git(r)
        c83_env = {"GAUNTLET_C83_SECRET_TOKEN": "synthetic"}
        rc_rec, _, out_rec = run_action_entry(r, "record", env_overrides=c83_env)
        graph83 = json.loads((r / ".sfci" / "graph.json").read_text(encoding="utf-8"))
        by_id83 = {t["id"]: t for t in graph83["tests"]}
        a_rec = by_id83.get("a/test_a.py::test_a", {})
        b_rec = by_id83.get("b/test_b.py::test_b", {})
        flags_ok = rc_rec == 0 and a_rec.get("unskippable") is True and b_rec.get("unskippable") is False
        (r / "app" / "util.py").write_text("def fn():\n    # benign comment\n    return 10\n")
        rc_gt, gt = run_pytest_ground_truth(r, env_overrides=c83_env)
        rc_sel, out83, out_sel = run_action_entry(r, "select", env_overrides=c83_env)
        select_ok = rc_gt == 0 and rc_sel == 0 and out83.get("selected-tests") == "1"
        report(
            flags_ok and select_ok,
            "83. Directory conftest full-env taint stays in its directory (sibling test skippable)",
            f"flags_ok={flags_ok} a={a_rec} b={b_rec} out={out83}\n{out_rec}\n{out_sel}",
        )

    # Case 84: benign runtime env reads (HOME) become fail-open globals, so
    # a missing HMAC key no longer blocks skipping, while a HOME change
    # still runs everything.
    with tempfile.TemporaryDirectory(prefix="sfci-py-c4-84-") as td:
        r = Path(td)
        (r / "app").mkdir()
        (r / "app" / "__init__.py").write_text("")
        (r / "app" / "util.py").write_text("def fn():\n    return 10\n")
        (r / "test_env.py").write_text(
            "import os\n"
            "from pathlib import Path\n"
            "from app.util import fn\n"
            "def test_home():\n"
            "    assert Path.home().name != ''\n"
            "    assert os.environ.get('LC_ALL') is not None or True\n"
            "def test_util():\n"
            "    assert fn() == 10\n"
        )
        _init_git(r)
        rc_rec, _, out_rec = run_action_entry(r, "record")
        graph84 = json.loads((r / ".sfci" / "graph.json").read_text(encoding="utf-8"))
        globals_ok = rc_rec == 0 and "env:HOME" in graph84.get("globalHashes", {})
        envsnap_ok = "HOME" not in graph84.get("envSnapshot", {})
        (r / "app" / "util.py").write_text("def fn():\n    # benign comment\n    return 10\n")
        rc_sel0, out0, out_sel0 = run_action_entry(r, "select", hmac_key=None)
        skip_ok = rc_sel0 == 0 and out0.get("selected-tests") == "0"
        rc_sel1, out1, out_sel1 = run_action_entry(
            r, "select", env_overrides={"LC_ALL": "sfci-gauntlet-lc-v2"}, hmac_key=None
        )
        runall_ok = out1.get("run-all") == "true"
        report(
            globals_ok and envsnap_ok and skip_ok and runall_ok,
            "84. Runtime env (HOME) is a fail-open global, not a per-test HMAC blocker",
            f"globals_ok={globals_ok} envsnap_ok={envsnap_ok} skip_ok={skip_ok} runall_ok={runall_ok} "
            f"out0={out0} out1={out1}\n{out_rec}\n{out_sel0}\n{out_sel1}",
        )

    return failures


def run_standalone_python_subprocess_cases() -> int:
    """Run 6 end-to-end cases (85-90) for exec'd child process tracking; return count of failures."""
    failures = 0

    def report(ok: bool, label: str, detail: str = "") -> None:
        nonlocal failures
        if not ok:
            failures += 1
        print(f"{'PASS' if ok else 'FAIL':10s} | subprocess       | {label}")
        if not ok and detail:
            print(detail[:3000])

    def records(r: Path) -> dict[str, dict]:
        p = r / ".sfci" / "graph.json"
        return {t["name"]: t for t in json.loads(p.read_text(encoding="utf-8"))["tests"]} if p.exists() else {}

    def catches(r: Path, expect: set[str], env: dict[str, str] | None = None) -> tuple[bool, str]:
        """Ground truth must fail exactly `expect`, and a selective (not run-all) run must reproduce it."""
        gt_rc, gt = run_pytest_ground_truth(r, env_overrides=env)
        rc, out, logs = run_action_entry(r, "select", env_overrides=env)
        failed = set(parse_pytest_failed(logs))
        ok = gt_rc != 0 and set(gt) == expect and rc != 0 and expect <= failed and out.get("run-all") == "false"
        return ok, f"expect={expect} gt={gt} sel={failed} out={out}\n{logs}"

    def skips(r: Path, selected: str) -> tuple[bool, str]:
        rc, out, logs = run_action_entry(r, "select")
        ok = rc == 0 and out.get("run-all") == "false" and out.get("selected-tests") == selected
        return ok, f"want selected={selected} out={out}\n{logs}"

    # Case 85: a worker script run as a child is skippable, and each kind of input it reads is tracked
    with tempfile.TemporaryDirectory(prefix="sfci-py-sp-85-") as td:
        r = Path(td)
        (r / "factory").mkdir()
        (r / "data").mkdir()
        files = {
            "pure.py": "def add(a, b):\n    return a + b\n",
            "data/cfg.json": '{"v": 1}',
            "factory/lib.py": "def tag():\n    return 'lib-v1'\n",
            "factory/worker.py": (
                "import json, os\n"
                "from pathlib import Path\n"
                "from lib import tag\n"
                "cfg = json.loads((Path(__file__).parents[1] / 'data' / 'cfg.json').read_text())\n"
                "print('worker-v1', tag(), cfg['v'], os.environ.get('MY_CHILD_FLAG'))\n"
            ),
            "test_sp.py": (
                "import subprocess, sys\n"
                "from pathlib import Path\n"
                "from pure import add\n"
                "WORKER = Path(__file__).resolve().parent / 'factory' / 'worker.py'\n"
                "def test_pure():\n"
                "    assert add(1, 2) == 3\n"
                "def test_worker():\n"
                "    out = subprocess.run([sys.executable, str(WORKER)], capture_output=True, text=True, check=True)\n"
                "    assert out.stdout.split() == ['worker-v1', 'lib-v1', '1', 'ok']\n"
            ),
        }
        for rel, body in files.items():
            (r / rel).write_text(body)
        _init_git(r)
        ok_env = {"MY_CHILD_FLAG": "ok"}
        os.environ.update(ok_env)
        rc_rec, _, out_rec = run_action_entry(r, "record")
        rec = records(r).get("test_worker", {})
        raw = (r / ".sfci" / "graph.json").read_text(encoding="utf-8")
        steps = [
            ("record", rc_rec == 0 and rec.get("unskippable") is False and "MY_CHILD_FLAG" not in raw, f"{rec}\n{out_rec}"),
            ("unchanged", *skips(r, "0")),
        ]
        (r / "pure.py").write_text("def add(a, b):\n    return b + a\n")
        steps.append(("unrelated edit", *skips(r, "1")))
        (r / "pure.py").write_text(files["pure.py"])
        for label, rel, old, new in (
            ("worker edit", "factory/worker.py", "worker-v1", "worker-v2"),
            ("worker import edit", "factory/lib.py", "lib-v1", "lib-v2"),
            ("worker data edit", "data/cfg.json", "1", "2"),
        ):
            (r / rel).write_text(files[rel].replace(old, new))
            steps.append((label, *catches(r, {"test_sp.py::test_worker"})))
            (r / rel).write_text(files[rel])
        steps.append(("inherited env", *catches(r, {"test_sp.py::test_worker"}, {"MY_CHILD_FLAG": "bad"})))
        os.environ.pop("MY_CHILD_FLAG")
        steps.append(("unset env", *catches(r, {"test_sp.py::test_worker"})))
        bad = [(label, detail) for label, ok, detail in steps if not ok]
        report(not bad, "85. Child worker script skippable; its code, imports, data, and inherited env are caught", str(bad))

    # Case 86: files outside the repo that predate the run are untracked, so the reader stays unskippable
    with (
        tempfile.TemporaryDirectory(prefix="sfci-py-sp-86-") as td,
        tempfile.TemporaryDirectory(prefix="sfci-py-sp-ext-") as ext_td,
        tempfile.TemporaryDirectory(prefix="sfci-py-sp-path-") as path_td,
    ):
        r = Path(td)
        ext_cfg = Path(ext_td) / "external.cfg"
        ext_flag = Path(ext_td) / "external.flag"
        ext_cfg.write_text("v1")
        (r / "test_ext.py").write_text(
            "import os, subprocess\n"
            f"CFG = {str(ext_cfg)!r}\n"
            "def cat(path):\n"
            "    return subprocess.run(['cat', path], capture_output=True, text=True, check=True).stdout\n"
            "def test_read():\n"
            "    assert cat(CFG) == 'v1'\n"
            "def test_read_via_link(tmp_path):\n"
            "    (tmp_path / 'link').symlink_to(CFG)\n"
            "    assert cat(str(tmp_path / 'link')) == 'v1'\n"
            "def test_absent():\n"
            f"    assert os.system('test ! -f {ext_flag}') == 0\n"
            "def test_scratch(tmp_path):\n"
            "    (tmp_path / 'f').write_text('mine')\n"
            "    assert cat(str(tmp_path / 'f')) == 'mine'\n"
        )
        _init_git(r)
        # Non-system PATH prefixes like GitHub Actions ubuntu-latest must not taint a skippable child.
        path_env = {"PATH": path_td + os.pathsep + os.environ.get("PATH", "")}
        rc_rec, _, out_rec = run_action_entry(r, "record", env_overrides=path_env)
        flags = {n: t["unskippable"] for n, t in records(r).items()}
        want = {"test_read": True, "test_read_via_link": True, "test_absent": True, "test_scratch": False}
        ext_cfg.write_text("v2")
        ext_flag.write_text("x")
        ok, detail = catches(
            r,
            {"test_ext.py::test_read", "test_ext.py::test_read_via_link", "test_ext.py::test_absent"},
            path_env,
        )
        ext_cfg.write_text("v1")
        ext_flag.unlink()
        shadow = Path(path_td) / "cat"
        shadow.write_text("#!/bin/sh\nexec /usr/bin/cat \"$@\"\n")
        shadow.chmod(0o755)
        rc_shadow, out_shadow, log_shadow = run_action_entry(r, "select", env_overrides=path_env)
        shadow_ok = rc_shadow == 0 and out_shadow.get("run-all") == "false" and out_shadow.get("selected-tests") == "4"
        report(
            rc_rec == 0 and flags == want and ok and shadow_ok,
            "86. Child reading a pre-existing outside file stays unskippable; tmp_path children do not",
            f"flags={flags}\n{out_rec}\n{detail}\nshadow={out_shadow}\n{log_shadow}",
        )

    # Case 87: a child left running by one test serves a later one over a pipe, with no new syscalls
    # that reveal it. Its code must be a dependency of both tests.
    with tempfile.TemporaryDirectory(prefix="sfci-py-sp-87-") as td:
        r = Path(td)
        echo = "import sys\nfor line in sys.stdin:\n    print('v1:' + line.strip(), flush=True)\n"
        (r / "echo.py").write_text(echo)
        (r / "test_daemon.py").write_text(
            "import subprocess, sys\n"
            "from pathlib import Path\n"
            "STATE = {}\n"
            "def ask(word):\n"
            "    if 'p' not in STATE:\n"
            "        STATE['p'] = subprocess.Popen(\n"
            "            [sys.executable, str(Path(__file__).with_name('echo.py'))],\n"
            "            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)\n"
            "    STATE['p'].stdin.write(word + '\\n')\n"
            "    STATE['p'].stdin.flush()\n"
            "    return STATE['p'].stdout.readline().strip()\n"
            "def test_first():\n    assert ask('a') == 'v1:a'\n"
            "def test_second():\n    assert ask('b') == 'v1:b'\n"
        )
        _init_git(r)
        rc_rec, _, out_rec = run_action_entry(r, "record")
        flags = {n: t["unskippable"] for n, t in records(r).items()}
        skip_ok, skip_detail = skips(r, "0")
        (r / "echo.py").write_text(echo.replace("v1", "v2"))
        ok, detail = catches(r, {"test_daemon.py::test_first", "test_daemon.py::test_second"})
        report(
            rc_rec == 0 and flags == {"test_first": False, "test_second": False} and skip_ok and ok,
            "87. Child process kept alive across tests is a dependency of every test it serves",
            f"flags={flags}\n{out_rec}\n{skip_detail}\n{detail}",
        )

    # Case 88: a session-scoped server child is reached over loopback, and the repo file it serves is tracked
    with tempfile.TemporaryDirectory(prefix="sfci-py-sp-88-") as td:
        r = Path(td)
        (r / "payload.txt").write_text("v1")
        (r / "srv.py").write_text(
            "import socketserver\n"
            "from pathlib import Path\n"
            "class H(socketserver.BaseRequestHandler):\n"
            "    def handle(self):\n"
            "        self.request.sendall(Path(__file__).with_name('payload.txt').read_bytes())\n"
            "with socketserver.TCPServer(('0.0.0.0', 0), H) as s:\n"
            "    print(s.server_address[1], flush=True)\n"
            "    s.serve_forever()\n"
        )
        (r / "test_srv.py").write_text(
            "import socket, subprocess, sys\n"
            "from pathlib import Path\n"
            "import pytest\n"
            "@pytest.fixture(scope='session')\n"
            "def port():\n"
            "    p = subprocess.Popen([sys.executable, str(Path(__file__).with_name('srv.py'))],\n"
            "                         stdout=subprocess.PIPE, text=True)\n"
            "    yield int(p.stdout.readline())\n"
            "    p.kill()\n"
            "    p.wait()\n"
            "@pytest.mark.parametrize('n', [1, 2])\n"
            "def test_fetch(port, n):\n"
            "    with socket.create_connection(('127.0.0.1', port), timeout=5) as c:\n"
            "        assert c.recv(64) == b'v1'\n"
            "def test_other():\n    assert True\n"
        )
        _init_git(r)
        rc_rec, _, out_rec = run_action_entry(r, "record")
        flags = {n: t["unskippable"] for n, t in records(r).items()}
        skip_ok, skip_detail = skips(r, "0")
        (r / "payload.txt").write_text("v2")
        ok, detail = catches(r, {"test_srv.py::test_fetch[1]", "test_srv.py::test_fetch[2]"})
        report(
            rc_rec == 0 and len(flags) == 3 and not any(flags.values()) and skip_ok and ok,
            "88. Server child of a session fixture is skippable over loopback; its repo file is caught",
            f"flags={flags}\n{out_rec}\n{skip_detail}\n{detail}",
        )

    # Case 89: code that runs in a forked child without execve is invisible, so it stays unskippable:
    # a repo preexec_fn, a bare os.fork, and a child started while a conftest is imported.
    with tempfile.TemporaryDirectory(prefix="sfci-py-sp-89-") as td:
        r = Path(td)
        (r / "sub").mkdir()
        hooks = "import os\ndef pre():\n    os.environ['X'] = '1'\ndef child():\n    os._exit(0)\n"
        (r / "hooks.py").write_text(hooks)
        (r / "sub" / "tool.sh").write_text("echo v1\n")
        (r / "sub" / "conftest.py").write_text(
            "import subprocess\n"
            "from pathlib import Path\n"
            "OUT = subprocess.run(['sh', str(Path(__file__).with_name('tool.sh'))], capture_output=True, text=True).stdout\n"
            "import pytest\n"
            "@pytest.fixture\ndef tool_out():\n    return OUT\n"
        )
        (r / "sub" / "test_conf.py").write_text("def test_conf(tool_out):\n    assert tool_out == 'v1\\n'\n")
        (r / "test_fork.py").write_text(
            "import os, subprocess\n"
            "import hooks\n"
            "def test_preexec():\n"
            "    subprocess.run(['true'], preexec_fn=hooks.pre, check=True)\n"
            "def test_fork():\n"
            "    pid = os.fork()\n"
            "    if pid == 0:\n"
            "        hooks.child()\n"
            "    assert os.waitpid(pid, 0)[1] == 0\n"
            "def test_setsid():\n"
            "    subprocess.run(['true'], preexec_fn=os.setsid, check=True)\n"
        )
        _init_git(r)
        rc_rec, _, out_rec = run_action_entry(r, "record")
        flags = {n: t["unskippable"] for n, t in records(r).items()}
        want = {"test_conf": True, "test_preexec": True, "test_fork": True, "test_setsid": False}
        (r / "hooks.py").write_text(
            "import os\ndef pre():\n    raise RuntimeError('x')\ndef child():\n    os._exit(3)\n"
        )
        (r / "sub" / "tool.sh").write_text("echo v2\n")
        gt_rc, gt = run_pytest_ground_truth(r)
        rc, _, logs = run_action_entry(r, "select")
        failed = set(parse_pytest_failed(logs))
        report(
            rc_rec == 0 and flags == want and gt_rc != 0 and len(gt) == 3 and rc != 0 and set(gt) <= failed,
            "89. preexec_fn, bare fork, and conftest-import children stay unskippable and are caught",
            f"flags={flags} gt={gt} sel={failed}\n{out_rec}\n{logs}",
        )

    # Case 90: an inherited secret or a missing HMAC key makes the inherited env unverifiable
    with tempfile.TemporaryDirectory(prefix="sfci-py-sp-90-") as td:
        r = Path(td)
        (r / "test_env.py").write_text(
            "import subprocess, sys\n"
            "CODE = \"import os; print(os.environ.get('MY_API_TOKEN'))\"\n"
            "def test_child():\n"
            "    out = subprocess.run([sys.executable, '-c', CODE], capture_output=True, text=True).stdout\n"
            "    assert out.strip() in ('None', 'gauntlet-tok-aaaa')\n"
            "def test_plain():\n    assert True\n"
        )
        _init_git(r)
        good = {"MY_API_TOKEN": "gauntlet-tok-aaaa"}
        bad_tok = {"MY_API_TOKEN": "gauntlet-tok-bbbb"}
        rc_a, _, out_a = run_action_entry(r, "record")
        clean = records(r).get("test_child", {}).get("unskippable")
        # The secret did not exist at record time
        ok_new, detail_new = catches(r, {"test_env.py::test_child"}, bad_tok)
        (r / ".sfci" / "graph.json").unlink()
        rc_b, _, out_b = run_action_entry(r, "record", env_overrides=good)
        raw = (r / ".sfci" / "graph.json").read_text(encoding="utf-8")
        secret_flag = records(r).get("test_child", {}).get("unskippable")
        ok_rot, detail_rot = catches(r, {"test_env.py::test_child"}, bad_tok)
        (r / ".sfci" / "graph.json").unlink()
        rc_c, _, out_c = run_action_entry(r, "record", hmac_key=None)
        nokey_flag = records(r).get("test_child", {}).get("unskippable")
        report(
            rc_a == rc_b == rc_c == 0
            and (clean, secret_flag, nokey_flag) == (False, True, True)
            and "gauntlet-tok" not in raw
            and ok_new
            and ok_rot,
            "90. Child inheriting an ambient secret, or no HMAC key, fails open without leaking the value",
            f"clean={clean} secret={secret_flag} nokey={nokey_flag}\n{detail_new}\n{detail_rot}\n{out_a}{out_b}{out_c}",
        )

    return failures


def run_standalone_python_incremental_cases() -> int:
    """Run 5 end-to-end incremental record cases (91-95) and return count of failures."""
    failures = 0
    push_main = {"GITHUB_EVENT_NAME": "push", "GITHUB_REF": "refs/heads/main"}

    def report(ok: bool, label: str, detail: str = "") -> None:
        nonlocal failures
        if not ok:
            failures += 1
        print(f"{'PASS' if ok else 'FAIL':10s} | incremental      | {label}")
        if not ok and detail:
            print(detail[:3000])

    def commit(r: Path) -> str:
        subprocess.check_call(["git", "add", "-A", ":!.sfci"], cwd=str(r))
        subprocess.check_call(["git", "commit", "-q", "--allow-empty", "-m", "change"], cwd=str(r))
        return subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=str(r), text=True).strip()

    def load(r: Path) -> tuple[dict, set[str]]:
        g = json.loads((r / ".sfci" / "graph.json").read_text(encoding="utf-8"))
        return g, {t["id"] for t in g["tests"]}

    def scaffold(r: Path) -> None:
        for mod in ("a", "b", "c"):
            (r / f"{mod}.py").write_text(f"def fn():\n    return '{mod}1'\n")
            (r / f"test_{mod}.py").write_text(f"import {mod}\ndef test_{mod}():\n    assert {mod}.fn()[0] == '{mod}'\n")
        (r / "README.md").write_text("v1\n")
        (r / "worker.py").write_text("import os\nprint(os.environ.get('INC_FLAG', 'unset'))\n")
        (r / "test_env.py").write_text(
            "import os, subprocess, sys\n"
            "from pathlib import Path\n"
            "def test_env():\n    assert os.environ.get('INC_DIRECT', 'x') == 'x'\n"
            "def test_child():\n"
            "    w = str(Path(__file__).with_name('worker.py'))\n"
            "    assert subprocess.check_output([sys.executable, w], text=True).strip() == 'unset'\n"
        )
        _init_git(r)

    def catches(r: Path, rel: str, body: str, expect: str, pytest_args: str = "-q --tb=no") -> tuple[bool, str]:
        orig = (r / rel).read_text()
        (r / rel).write_text(body)
        gt_rc, gt = run_pytest_ground_truth(r)
        rc, out, logs = run_action_entry(r, "select", pytest_args=pytest_args)
        (r / rel).write_text(orig)
        failed = parse_pytest_failed(logs)
        ok = gt_rc != 0 and gt == [expect] and rc != 0 and failed == [expect] and out.get("run-all") == "false"
        return ok, f"gt={gt} sel={failed} out={out}\n{logs}"

    def incremental_flow(r: Path, pytest_args: str) -> tuple[bool, str]:
        def record() -> tuple[int, dict[str, str], str]:
            return run_action_entry(r, "auto", env_overrides=push_main, pytest_args=pytest_args)

        rc0, out0, log0 = record()
        g0, ids0 = load(r)
        # One module edited, one test deleted, one test added
        (r / "a.py").write_text("def fn():\n    return 'a2'\n")
        (r / "test_c.py").unlink()
        (r / "c.py").unlink()
        (r / "d.py").write_text("def fn():\n    return 'd1'\n")
        (r / "test_d.py").write_text("import d\ndef test_d():\n    assert d.fn()[0] == 'd'\n")
        return rc0 == 0 and out0.get("run-all") == "true" and len(ids0) == 5, f"{out0}\n{log0}"

    # Case 91: a commit that edits, deletes, and adds re-records only what changed
    for case, pytest_args in ((91, "-q --tb=no"), (92, "-q --tb=no -n 2")):
        if case == 92 and subprocess.run([PY_BIN, "-c", "import xdist"], capture_output=True).returncode != 0:
            print("SKIP       | incremental      | 92. pytest-xdist not installed; incremental -n 2 not exercised")
            continue
        with tempfile.TemporaryDirectory(prefix=f"sfci-py-inc-{case}-") as td:
            r = Path(td)
            scaffold(r)
            base_ok, base_detail = incremental_flow(r, pytest_args)
            # d.py is an unknown source, which selection must refuse to reason about
            commit(r)
            rc1, out1, log1 = run_action_entry(r, "auto", env_overrides=push_main, pytest_args=pytest_args)
            unknown_ok = rc1 == 0 and out1.get("run-all") == "true"
            # Now edit b, drop test_d.py, and add a test in a new file for known code. test_child
            # is selected too: its interpreter lists the repo root to import, and that changed.
            (r / "b.py").write_text("def fn():\n    return 'b2'\n")
            (r / "test_d.py").unlink()
            (r / "test_e.py").write_text("import a\ndef test_e():\n    assert a.fn() == 'a2'\n")
            head = commit(r)
            rc2, out2, log2 = run_action_entry(r, "auto", env_overrides=push_main, pytest_args=pytest_args)
            graph, ids = load(r)
            inc_ok = (
                rc2 == 0
                and out2.get("run-all") == "false"
                and (out2.get("total-tests"), out2.get("selected-tests"), out2.get("skipped-tests")) == ("5", "3", "2")
                and out2.get("should-save-cache") == "true"
                and "record (incremental)" in log2
                and graph["baseCommit"] == head
                and ids
                == {"test_a.py::test_a", "test_b.py::test_b", "test_e.py::test_e", "test_env.py::test_env", "test_env.py::test_child"}
                and "test_d.py" not in graph["testFileHashes"]
                and GAUNTLET_HMAC_KEY not in json.dumps(graph)
            )
            rc3, out3, log3 = run_action_entry(r, "select", pytest_args=pytest_args)
            idle_ok = rc3 == 0 and out3.get("selected-tests") == "0"
            details = [base_detail, f"{out1}\n{log1}", f"{out2}\n{sorted(ids)}\n{log2}", f"{out3}\n{log3}"]
            oks = [base_ok, unknown_ok, inc_ok, idle_ok]
            # Regressions in a kept test, a re-recorded test, a new test, and a kept child's env
            for rel, body, expect in (
                ("worker.py", "print('broken')\n", "test_env.py::test_child"),
                ("b.py", "def fn():\n    return 'x'\n", "test_b.py::test_b"),
            ):
                ok, detail = catches(r, rel, body, expect, pytest_args)
                oks.append(ok)
                details.append(detail)
            (r / "a.py").write_text("def fn():\n    return 'zz'\n")
            gt_rc, gt = run_pytest_ground_truth(r)
            rc, out, logs = run_action_entry(r, "select", pytest_args=pytest_args)
            oks.append(
                gt == ["test_a.py::test_a", "test_e.py::test_e"]
                and rc != 0
                and parse_pytest_failed(logs) == gt
                and out.get("run-all") == "false"
            )
            details.append(f"gt={gt} out={out}\n{logs}")
            (r / "a.py").write_text("def fn():\n    return 'a2'\n")
            for key, expect in (("INC_FLAG", "test_env.py::test_child"), ("INC_DIRECT", "test_env.py::test_env")):
                gt_rc, gt = run_pytest_ground_truth(r, {key: "bad"})
                rc, out, logs = run_action_entry(r, "select", env_overrides={key: "bad"}, pytest_args=pytest_args)
                oks.append(
                    gt == [expect] and rc != 0 and expect in parse_pytest_failed(logs) and out.get("run-all") == "false"
                )
                details.append(f"gt={gt} out={out}\n{logs}")
            report(
                all(oks),
                f"{case}. Incremental record merges, prunes, and adds tests, and later selects still catch regressions"
                + (" (xdist -n 2)" if case == 92 else ""),
                f"oks={oks}\n" + "\n".join(d for ok, d in zip(oks, details) if not ok),
            )

    # Case 93: nothing affected runs no test bodies yet advances baseCommit
    with tempfile.TemporaryDirectory(prefix="sfci-py-inc-93-") as td:
        r = Path(td)
        scaffold(r)
        run_action_entry(r, "auto", env_overrides=push_main)
        (r / "README.md").write_text("v2\n")
        (r / "a.py").write_text("# benign comment\ndef fn():\n    return 'a1'\n")
        head = commit(r)
        rc1, out1, log1 = run_action_entry(r, "auto", env_overrides=push_main)
        graph, ids = load(r)
        zero_ok = (
            rc1 == 0
            and (out1.get("run-all"), out1.get("selected-tests"), out1.get("skipped-tests")) == ("false", "0", "5")
            and out1.get("skip-pct") == "100.0"
            and out1.get("should-save-cache") == "true"
            and graph["baseCommit"] == head
            and len(ids) == 5
            and " passed" not in log1
        )
        ok_a, d_a = catches(r, "a.py", "def fn():\n    return 'x'\n", "test_a.py::test_a")
        ok_c, d_c = catches(r, "worker.py", "print('broken')\n", "test_env.py::test_child")
        report(
            zero_ok and ok_a and ok_c,
            "93. Incremental record with 0 affected tests refreshes baseCommit and still catches regressions",
            f"zero_ok={zero_ok} {out1}\n{log1}\n{d_a}\n{d_c}",
        )

    # Case 94: a failing affected test keeps the old graph; a conftest change records everything
    with tempfile.TemporaryDirectory(prefix="sfci-py-inc-94-") as td:
        r = Path(td)
        scaffold(r)
        run_action_entry(r, "auto", env_overrides=push_main)
        before = (r / ".sfci" / "graph.json").read_text(encoding="utf-8")
        (r / "a.py").write_text("def fn():\n    return 'x'\n")
        commit(r)
        gt_rc, gt = run_pytest_ground_truth(r)
        rc1, out1, log1 = run_action_entry(r, "auto", env_overrides=push_main)
        fail_ok = (
            gt == ["test_a.py::test_a"]
            and rc1 != 0
            and parse_pytest_failed(log1) == gt
            and out1.get("should-save-cache") == "false"
            and (r / ".sfci" / "graph.json").read_text(encoding="utf-8") == before
        )
        (r / "a.py").write_text("def fn():\n    return 'a1'\n")
        (r / "conftest.py").write_text("X = 1\n")
        head = commit(r)
        rc2, out2, log2 = run_action_entry(r, "auto", env_overrides=push_main)
        graph, ids = load(r)
        full_ok = rc2 == 0 and out2.get("run-all") == "true" and len(ids) == 5 and graph["baseCommit"] == head
        (r / ".sfci" / "graph.json").write_text('{"version": 2}', encoding="utf-8")
        rc3, out3, log3 = run_action_entry(r, "auto", env_overrides=push_main)
        corrupt_ok = rc3 == 0 and out3.get("run-all") == "true" and len(load(r)[1]) == 5
        report(
            fail_ok and full_ok and corrupt_ok,
            "94. Incremental record reports failures without saving and falls back to full on conftest or corrupt cache",
            f"fail_ok={fail_ok} {out1}\nfull_ok={full_ok} {out2}\ncorrupt_ok={corrupt_ok} {out3}\n{log1}\n{log2}\n{log3}",
        )

    # Case 95: a test reads module state that an earlier test left behind. Re-recording only one of
    # the two must keep the link, whichever side is re-recorded.
    with tempfile.TemporaryDirectory(prefix="sfci-py-inc-95-") as td:
        r = Path(td)
        state = (
            "import subprocess\n"
            "_CFG = None\n"
            "_VAL = None\n"
            "def warm():\n"
            "    global _CFG\n"
            "    _CFG = 'cfg-v1'\n"
            "    return _CFG\n"
            "def load():\n"
            "    global _VAL\n"
            "    _VAL = subprocess.check_output(['cat', 'val.txt'], text=True)\n"
            "    return _VAL\n"
            "def late():\n"
            "    global _CFG\n"
            "    _CFG = _CFG or 'cfg-v1'\n"
            "    return 'late'\n"
            "def read():\n"
            "    return _CFG, _VAL\n"
        )
        (r / "state.py").write_text(state)
        (r / "val.txt").write_text("val-v1")
        (r / "fmt.py").write_text("def ok(got):\n    return got[0] in (None, 'cfg-v1') and got[1] in (None, 'val-v1')\n")
        (r / "test_b_warm.py").write_text(
            "import state\ndef test_warm():\n    assert state.warm()\ndef test_load():\n    assert state.load()\n"
        )
        (r / "test_c_read.py").write_text("import fmt, state\ndef test_read():\n    assert fmt.ok(state.read())\n")
        _init_git(r)
        rc0, _, log0 = run_action_entry(r, "auto", env_overrides=push_main)
        # Only the reader is affected, so it is recorded in a process where nothing warmed the state
        (r / "fmt.py").write_text(
            "def ok(got):\n    cfg, val = got\n    return cfg in (None, 'cfg-v1') and val in (None, 'val-v1')\n"
        )
        commit(r)
        rc1, out1, log1 = run_action_entry(r, "auto", env_overrides=push_main)
        reader_ok = rc0 == rc1 == 0 and (out1.get("run-all"), out1.get("selected-tests")) == ("false", "1")
        reader = "test_c_read.py::test_read"
        ok_fn, d_fn = catches(r, "state.py", state.replace("_CFG = 'cfg-v1'\n", "_CFG = 'cfg-v2'\n", 1), reader)
        ok_child, d_child = catches(r, "val.txt", "val-v2", reader)
        # Now only a new mutating test is recorded, and the reader is kept
        (r / "test_a_late.py").write_text("import state\ndef test_late():\n    assert state.late()\n")
        commit(r)
        rc2, out2, log2 = run_action_entry(r, "auto", env_overrides=push_main)
        mutator_ok = rc2 == 0 and (out2.get("run-all"), out2.get("selected-tests")) == ("false", "1")
        (r / "test_b_warm.py").unlink()
        commit(r)
        rc3, out3, log3 = run_action_entry(r, "auto", env_overrides=push_main)
        mutator_ok = mutator_ok and rc3 == 0 and out3.get("run-all") == "false"
        ok_new, d_new = catches(r, "state.py", state.replace("_CFG or 'cfg-v1'", "_CFG or 'cfg-v2'"), reader)
        report(
            reader_ok and ok_fn and ok_child and mutator_ok and ok_new,
            "95. Incremental record keeps the link from a test that mutates module state to a later reader",
            f"reader_ok={reader_ok} {out1} fn={ok_fn} child={ok_child} mutator_ok={mutator_ok} {out2} {out3} new={ok_new}\n"
            f"{d_fn}\n{d_child}\n{d_new}\n{log0}\n{log1}\n{log2}\n{log3}",
        )

    return failures


def run_standalone_python_review2_cases() -> int:
    """Run 7 end-to-end child-process, path, socket, and env cases (96-102); return count of failures."""
    failures = 0

    def report(ok: bool, label: str, detail: str = "") -> None:
        nonlocal failures
        if not ok:
            failures += 1
        print(f"{'PASS' if ok else 'FAIL':10s} | review2          | {label}")
        if not ok and detail:
            print(detail[:6000])

    def records(r: Path) -> dict[str, dict]:
        p = r / ".sfci" / "graph.json"
        if not p.exists():
            return {}
        g = json.loads(p.read_text(encoding="utf-8"))
        table = g["stringTable"]
        return {t["name"]: {**t, "assets": {table[i] for i in t["assets"]}} for t in g["tests"]}

    def flags(r: Path) -> dict[str, bool]:
        return {n: t["unskippable"] for n, t in records(r).items()}

    def catches(
        r: Path, expect: set[str], env: dict[str, str] | None = None, cmd_prefix: tuple[str, ...] = ()
    ) -> tuple[bool, str]:
        """Ground truth must fail exactly `expect`, and a selective (not run-all) run must reproduce it."""
        gt_rc, gt = run_pytest_ground_truth(r, env, cmd_prefix)
        rc, out, logs = run_action_entry(r, "select", env_overrides=env, cmd_prefix=cmd_prefix)
        failed = set(parse_pytest_failed(logs))
        ok = gt_rc != 0 and set(gt) == expect and rc != 0 and expect <= failed and out.get("run-all") == "false"
        return ok, f"expect={expect} gt={gt} sel={failed} out={out}\n{logs}"

    def selects(r: Path, count: str, env: dict[str, str] | None = None) -> tuple[bool, str]:
        rc, out, logs = run_action_entry(r, "select", env_overrides=env)
        ok = rc == 0 and out.get("run-all") == "false" and out.get("selected-tests") == count
        return ok, f"want selected={count} out={out}\n{logs}"

    def finish(label: str, steps: list[tuple]) -> None:
        bad = [(name, detail) for name, ok, detail in steps if not ok]
        report(not bad, label, "\n".join(f"[{name}] {detail}" for name, detail in bad))

    # Case 96: repo code between fork and execvp runs unseen, even though the child later execs
    with tempfile.TemporaryDirectory(prefix="sfci-py-r2-96-") as td:
        r = Path(td)
        (r / "hooks.py").write_text("def before_exec():\n    return 0\n")
        (r / "test_fork.py").write_text(
            "import os, subprocess\n"
            "import hooks\n"
            "def run(pid):\n"
            "    if pid == 0:\n"
            "        try:\n"
            "            hooks.before_exec()\n"
            "            os.execvp('true', ['true'])\n"
            "        finally:\n"
            "            os._exit(3)\n"
            "    return os.waitpid(pid, 0)[1]\n"
            "def test_fork():\n    assert run(os.fork()) == 0\n"
            "def test_forkpty():\n    assert run(os.forkpty()[0]) == 0\n"
            "def test_popen():\n    subprocess.run(['true'], check=True)\n"
        )
        _init_git(r)
        rc, _, log = run_action_entry(r, "record")
        got = flags(r)
        (r / "hooks.py").write_text("def before_exec():\n    raise RuntimeError('broken')\n")
        finish(
            "96. Repo code between os.fork or os.forkpty and execvp keeps the test unskippable",
            [
                ("record", rc == 0 and got == {"test_fork": True, "test_forkpty": True, "test_popen": False}, f"{got}\n{log}"),
                ("helper", *catches(r, {"test_fork.py::test_fork", "test_fork.py::test_forkpty"})),
            ],
        )

    # Case 97: `link/../x` names the sibling of the link's target, not the sibling of the link
    with (
        tempfile.TemporaryDirectory(prefix="sfci-py-r2-97-") as td,
        tempfile.TemporaryDirectory(prefix="sfci-py-r2-ext-") as ext_td,
    ):
        r = Path(td)
        for d in ("actual/sub", "other/sub"):
            (r / d).mkdir(parents=True)
        (r / "data.txt").write_text("decoy")
        (r / "out.txt").write_text("decoy")
        (r / "actual" / "data.txt").write_text("v1")
        (r / "actual" / "sub" / "keep").write_text("")
        (r / "other" / "data.txt").write_text("v2")
        (r / "other" / "sub" / "keep").write_text("")
        (Path(ext_td) / "sub").mkdir()
        (Path(ext_td) / "out.txt").write_text("v1")
        (r / "link").symlink_to("actual/sub")
        (r / "esc").symlink_to(Path(ext_td) / "sub")
        (r / "test_link.py").write_text(
            "import subprocess\n"
            "def cat(p, cwd='.'):\n    return subprocess.check_output(['cat', p], cwd=cwd, text=True)\n"
            "def test_child():\n    assert cat('link/../data.txt') == 'v1'\n"
            "def test_child_cwd():\n    assert cat('../data.txt', cwd='link') == 'v1'\n"
            "def test_escape():\n    assert cat('esc/../out.txt') == 'v1'\n"
            "def test_other():\n    assert True\n"
        )
        _init_git(r)
        rc, _, log = run_action_entry(r, "record")
        recs = records(r)
        want = {"test_child": False, "test_child_cwd": False, "test_escape": True, "test_other": False}
        assets = {n: recs[n]["assets"] for n in ("test_child", "test_child_cwd")}
        tracked = all({"link", "actual/data.txt"} <= a and "data.txt" not in a for a in assets.values())
        both = {"test_link.py::test_child", "test_link.py::test_child_cwd"}
        steps = [
            ("record", rc == 0 and flags(r) == want and tracked, f"{flags(r)} {assets}\n{log}"),
            ("unchanged", *selects(r, "1")),
        ]
        (r / "actual" / "data.txt").write_text("v2")
        steps.append(("target edit", *catches(r, both)))
        (r / "actual" / "data.txt").write_text("v1")
        (r / "link").unlink()
        (r / "link").symlink_to("other/sub")
        steps.append(("retarget", *catches(r, both)))
        (r / "link").unlink()
        (r / "link").symlink_to("actual/sub")
        (Path(ext_td) / "out.txt").write_text("v2")
        steps.append(("outside edit", *catches(r, {"test_link.py::test_escape"})))
        finish("97. Path through a symlink and `..` is tracked at the file the kernel opens", steps)

    # Case 98: a datagram socket that first talked to a traced peer is not trusted for the next one
    with tempfile.TemporaryDirectory(prefix="sfci-py-r2-98-") as td:
        r = Path(td)
        reply = {"body": b"ext-v1"}
        ext = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        ext.bind(("127.0.0.1", 0))

        def serve() -> None:
            while True:
                try:
                    _, peer = ext.recvfrom(64)
                except OSError:
                    return
                if peer[1] == 0:
                    return
                ext.sendto(reply["body"], peer)

        threading.Thread(target=serve, daemon=True).start()
        (r / "udp.py").write_text(
            "import socket, sys\n"
            "def sock():\n"
            "    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n"
            "    s.bind(('127.0.0.1', 0))\n"
            "    s.settimeout(5)\n"
            "    return s\n"
            "client, server = sock(), sock()\n"
            "client.sendto(b'ping', server.getsockname())\n"
            "data, peer = server.recvfrom(64)\n"
            "server.sendto(data, peer)\n"
            "out = client.recvfrom(64)[0]\n"
            "if len(sys.argv) > 1:\n"
            "    client.sendto(b'payload-must-not-be-logged', ('127.0.0.1', int(sys.argv[1])))\n"
            "    out = client.recvfrom(64)[0]\n"
            "print(out.decode())\n"
        )
        (r / "test_udp.py").write_text(
            "import subprocess, sys\n"
            "def run(*args):\n"
            "    return subprocess.check_output([sys.executable, 'udp.py', *args], text=True).strip()\n"
            "def test_local():\n    assert run() == 'ping'\n"
            f"def test_external():\n    assert run('{ext.getsockname()[1]}') == 'ext-v1'\n"
        )
        _init_git(r)
        try:
            with tempfile.NamedTemporaryFile(prefix="sfci-taint-") as taint:
                rc, _, log = run_action_entry(r, "record", env_overrides={"SFCI_DEBUG_TAINT": taint.name})
                reasons = Path(taint.name).read_text(encoding="utf-8")
            got = flags(r)
            log_ok = "sendto peer" in reasons and "payload-must-not-be-logged" not in reasons
            reply["body"] = b"ext-v2"
            finish(
                "98. UDP socket that moves from a traced peer to an external one stays unskippable",
                [
                    ("record", rc == 0 and got == {"test_local": False, "test_external": True}, f"{got}\n{log}"),
                    ("debug log", log_ok, reasons),
                    ("external change", *catches(r, {"test_udp.py::test_external"})),
                ],
            )
        finally:
            ext.close()

    # Case 99: only named lookup files under /etc are exempt. Changing /etc needs root, so the
    # failing run sees an edited copy bind-mounted in a private user namespace when one is allowed.
    with tempfile.TemporaryDirectory(prefix="sfci-py-r2-99-") as td, tempfile.NamedTemporaryFile() as edited:
        from sfci_py.strace_tracer import parse_strace_per_scope

        r = Path(td)
        etc_file = next(
            p for p in ("/etc/debian_version", "/etc/issue", "/etc/shells", "/etc/profile") if os.path.isfile(p)
        )
        original = Path(etc_file).read_text(encoding="utf-8")
        (r / "expected.txt").write_text(original)
        (r / "test_etc.py").write_text(
            "import subprocess\n"
            "def cat(p):\n    return subprocess.check_output(['cat', p], text=True)\n"
            f"def test_app_conf():\n    assert cat({etc_file!r}) == cat('expected.txt')\n"
            "def test_hosts():\n    assert cat('/etc/hosts') is not None\n"
            "def test_git(tmp_path):\n"
            "    subprocess.run(['git', 'init', '-q', str(tmp_path / 'g')], check=True)\n"
        )
        _init_git(r)
        rc, _, log = run_action_entry(r, "record")
        got = flags(r)

        def probe(path: str, ret: str) -> bool:
            lines = [
                '10 lstat("/__sfci_scope_push__/test:0", 0x0) = -1 ENOENT',
                "10 vfork() = 11",
                '11 execve("/bin/cat", ["cat"], 0x0) = 0',
                f'11 openat(AT_FDCWD<{r}>, "{path}", O_RDONLY) = {ret}',
                "11 +++ exited with 0 +++",
            ]
            return parse_strace_per_scope("\n".join(lines), r, r)["test:0"]["unskippable"]

        probes = [
            (p, ret, probe(p, ret))
            for p, ret in (
                ("/etc/app.conf", "3</etc/app.conf>"),
                ("/etc/app.conf.d/x", "3</etc/app.conf.d/x>"),
                ("/etc/hosts.app", "-1 ENOENT (No such file or directory)"),
                ("/etc/hosts", "3</etc/hosts>"),
                ("/etc/ssl/openssl.cnf", "3</etc/ssl/openssl.cnf>"),
                ("/etc/selinux/config", "-1 ENOENT (No such file or directory)"),
                ("/etc/selinux/config", "3</etc/selinux/config>"),
            )
        ]
        steps = [
            ("record", rc == 0 and got == {"test_app_conf": True, "test_hosts": False, "test_git": False}, f"{got}\n{log}"),
            ("probes", [tainted for _, _, tainted in probes] == [True, True, True, False, False, False, False], str(probes)),
        ]
        Path(edited.name).write_text(original + "edited\n", encoding="utf-8")
        prefix = ("unshare", "-Urm", "sh", "-c", 'mount --bind "$0" "$1" && shift && exec "$@"', edited.name, etc_file)
        if shutil.which("unshare") and subprocess.run([*prefix, "true"], capture_output=True).returncode == 0:
            steps.append(("edited /etc", *catches(r, {"test_etc.py::test_app_conf"}, cmd_prefix=prefix)))
        else:
            print("NOTE       | review2          | 99. user namespaces unavailable; edited /etc run not exercised")
        finish("99. Child reading an arbitrary /etc file stays unskippable; standard lookups do not", steps)

    # Case 100: runner bookkeeping in the inherited env is ignored, but lookalike names are not
    with tempfile.TemporaryDirectory(prefix="sfci-py-r2-100-") as td:
        r = Path(td)
        keys = ("GITHUB_DEPLOY_TARGET", "PYTEST_APP_MODE", "PYTEST_APP_TOKEN", "AZURE_CLIENT_SECRET")
        code = f"import os; print([os.environ.get(k) for k in {keys!r}])"
        (r / "test_env.py").write_text(
            "import os, subprocess, sys\n"
            f"CODE = {code!r}\n"
            "def test_child():\n"
            "    out = subprocess.check_output([sys.executable, '-c', CODE], text=True)\n"
            "    assert out.strip() == '[None, None, None, None]'\n"
            "def test_direct():\n    assert os.environ.get('PYTEST_APP_MODE') is None\n"
        )
        _init_git(r)
        with tempfile.TemporaryDirectory(prefix="sfci-py-r2-gh-") as gh_td:
            def runner_env(run: str) -> dict[str, str]:
                return {
                    "AZURE_EXTENSION_DIR": f"/opt/az/{run}",
                    "XAUTHORITY": f"/run/{run}",
                    "GITHUB_PATH": f"{gh_td}/{run}",
                    "GITHUB_SHA": run,
                    "GITHUB_RUN_ID": run,
                    "GITHUB_HEAD_REF": run,
                }

            rc, _, log = run_action_entry(r, "record", env_overrides=runner_env("main"))
            got = flags(r)
            pr = runner_env("pr")
            steps = [
                ("record", rc == 0 and got == {"test_child": False, "test_direct": False}, f"{got}\n{log}"),
                ("runner churn", *selects(r, "0", pr)),
            ]
            child, direct = "test_env.py::test_child", "test_env.py::test_direct"
            for key, expect in (
                ("GITHUB_DEPLOY_TARGET", {child}),
                ("PYTEST_APP_MODE", {child, direct}),
                ("PYTEST_APP_TOKEN", {child}),
                ("AZURE_CLIENT_SECRET", {child}),
            ):
                steps.append((key, *catches(r, expect, {**pr, key: "gauntlet-bad-value"})))
        finish("100. GitHub runner env churn is ignored; custom GITHUB_, PYTEST_, and AZURE_ values are caught", steps)

    # Case 101: outside inputs are stored by absolute path, so a checkout at another depth agrees
    with tempfile.TemporaryDirectory(prefix="sfci-py-r2-101-") as td:
        base = Path(td).resolve()
        xdg = base / "xdg"
        gitconfig = xdg / "git" / "config"
        gitconfig.parent.mkdir(parents=True)
        gitconfig.write_text("[user]\n\tname = v1\n")
        r = base / "one"
        r.mkdir()
        (r / "test_home.py").write_text(
            "import os, subprocess\n"
            "def test_cfg():\n"
            "    cfg = os.path.join(os.environ['XDG_CONFIG_HOME'], 'git', 'config')\n"
            "    assert 'v1' in subprocess.check_output(['cat', cfg], text=True)\n"
            "def test_other():\n    assert True\n"
        )
        env = {"XDG_CONFIG_HOME": str(xdg)}
        _init_git(r)
        rc, _, log = run_action_entry(r, "record", env_overrides=env)
        assets = records(r).get("test_cfg", {}).get("assets", [])
        portable = str(gitconfig) in assets and not any(a.startswith("..") for a in assets)
        moved = base / "a" / "b" / "c" / "one"
        moved.parent.mkdir(parents=True)
        shutil.move(str(r), str(moved))
        steps = [
            ("record", rc == 0 and portable and flags(moved).get("test_cfg") is False, f"{assets}\n{log}"),
            ("moved", *selects(moved, "0", env)),
        ]
        gitconfig.write_text("[user]\n\tname = v2\n")
        steps.append(("outside edit", *catches(moved, {"test_home.py::test_cfg"}, env)))
        finish("101. Outside inputs hash the same from a checkout at another depth, and edits are caught", steps)

    # Case 102: a short HMAC key is redacted like a long one
    with tempfile.TemporaryDirectory(prefix="sfci-py-r2-102-") as td:
        r = Path(td)
        (r / "calc.py").write_text("def fn():\n    return 1\n")
        (r / "test_key.py").write_text(
            "import pytest\nimport calc\n"
            "@pytest.mark.parametrize('v', ['zQ7'])\n"
            "def test_param(v):\n    assert calc.fn() == 1\n"
        )
        _init_git(r)
        rc, _, log = run_action_entry(r, "record", hmac_key="zQ7")
        raw = (r / ".sfci" / "graph.json").read_text(encoding="utf-8")
        (r / "calc.py").write_text("def fn():\n    return 2\n")
        gt_rc, gt = run_pytest_ground_truth(r)
        rc_sel, _, sel_log = run_action_entry(r, "select", hmac_key="zQ7")
        finish(
            "102. A three-character HMAC key is redacted from the graph and its test still runs",
            [
                ("redacted", rc == 0 and "zQ7" not in raw and "<redacted:" in raw, f"{raw}\n{log}"),
                ("caught", gt == ["test_key.py::test_param[zQ7]"] and rc_sel != 0 and set(gt) <= set(parse_pytest_failed(sel_log)), sel_log),
            ],
        )

    return failures


def run_standalone_python_split_job_cases() -> int:
    """Adversarial end-to-end cases for split CI jobs, negative imports, and failing record stats."""
    failures = 0

    def finish(name: str, checks: list[tuple[str, bool, str]]) -> None:
        nonlocal failures
        bad = [(label, detail) for label, ok, detail in checks if not ok]
        if bad:
            failures += 1
            print(f"FAIL       | split-job        | {name}")
            for label, detail in bad:
                print(f"  {label}: {detail[:600]}")
        else:
            print(f"PASS       | split-job        | {name}")

    def gt_pytest(r: Path, *extra: str) -> tuple[int, list[str]]:
        proc = subprocess.run(
            [PY_BIN, "-m", "pytest", "-q", "--tb=no", *extra],
            cwd=r,
            capture_output=True,
            text=True,
            check=False,
        )
        return proc.returncode, parse_pytest_failed((proc.stdout or "") + "\n" + (proc.stderr or ""))

    # Case 103: split CI jobs skip modified unreferenced sibling tests/scripts without fail-open,
    # while imported sibling tests and executed scripts still catch real regressions.
    with tempfile.TemporaryDirectory(prefix="sfci-py-split-103-") as td:
        r = Path(td)
        (r / "app").mkdir()
        (r / "tests").mkdir()
        (r / "deploy").mkdir()
        (r / "app" / "__init__.py").write_text("")
        (r / "app" / "ui.py").write_text("def label():\n    return 'ok'\n")
        (r / "tests" / "__init__.py").write_text("")
        (r / "tests" / "test_imported_sibling.py").write_text(
            "def shared_helper():\n    return 'v1'\n\ndef test_helper_unit():\n    assert shared_helper() == 'v1'\n"
        )
        (r / "tests" / "test_fast.py").write_text(
            "import subprocess\n"
            "def test_try_script():\n"
            "    out = subprocess.check_output(['bash', 'deploy/try.sh'], text=True).strip()\n"
            "    assert out == 'try-v1'\n"
        )
        (r / "tests" / "test_browser.py").write_text(
            "from app.ui import label\n"
            "from tests.test_imported_sibling import shared_helper\n"
            "def test_ui_only():\n    assert label() == 'ok'\n"
            "def test_uses_sibling():\n    assert shared_helper() == 'v1'\n"
        )
        (r / "deploy" / "check-boundaries.py").write_text("VALUE = 1\n")
        (r / "deploy" / "try.sh").write_text("#!/usr/bin/env bash\necho try-v1\n")
        _init_git(r)

        fast_env = {"SFCI_INPUT_GRAPH_PATH": ".sfci/graph-fast.json"}
        browser_env = {"SFCI_INPUT_GRAPH_PATH": ".sfci/graph-browser.json"}
        fast_args = "-q --tb=no --ignore=tests/test_browser.py"
        browser_args = "-q --tb=no tests/test_browser.py"

        rc_f, _, log_f = run_action_entry(r, "record", env_overrides=fast_env, pytest_args=fast_args)
        rc_b, _, log_b = run_action_entry(r, "record", env_overrides=browser_env, pytest_args=browser_args)
        fast_graph = json.loads((r / ".sfci" / "graph-fast.json").read_text(encoding="utf-8"))
        try_rec = next(
            (t for t in fast_graph.get("tests", []) if t.get("id") == "tests/test_fast.py::test_try_script"),
            {},
        )

        # Edit existing sibling test, unimported .py script, and .sh script not touched by browser-tests
        (r / "tests" / "test_fast.py").write_text(
            "import subprocess\n"
            "def test_try_script():\n"
            "    # comment edit\n"
            "    out = subprocess.check_output(['bash', 'deploy/try.sh'], text=True).strip()\n"
            "    assert out == 'try-v1'\n"
        )
        (r / "deploy" / "check-boundaries.py").write_text("VALUE = 2\n")
        (r / "deploy" / "try.sh").write_text("#!/usr/bin/env bash\necho try-broken\n")

        rc_b_sel, out_b_sel, log_b_sel = run_action_entry(
            r, "select", env_overrides=browser_env, pytest_args=browser_args
        )
        gt_f_rc, gt_f = gt_pytest(r, "--ignore=tests/test_browser.py")
        rc_f_sel, out_f_sel, log_f_sel = run_action_entry(
            r, "select", env_overrides=fast_env, pytest_args=fast_args
        )
        f_failed = parse_pytest_failed(log_f_sel)

        # Reset and break the sibling test file that browser-tests DOES import
        subprocess.run(["git", "checkout", "--", "."], cwd=r, check=True)
        (r / "tests" / "test_imported_sibling.py").write_text(
            "def shared_helper():\n    return 'v2-broken'\n\ndef test_helper_unit():\n    assert shared_helper() == 'v1'\n"
        )
        gt_b_rc, gt_b = gt_pytest(r, "tests/test_browser.py")
        rc_b_imp, out_b_imp, log_b_imp = run_action_entry(
            r, "select", env_overrides=browser_env, pytest_args=browser_args
        )
        b_imp_failed = parse_pytest_failed(log_b_imp)

        finish(
            "103. Split-job modified sibling test/scripts skip cleanly while imported sibling and executed script still catch failures",
            [
                ("record", rc_f == 0 and rc_b == 0, f"fast={rc_f} browser={rc_b}\n{log_f}\n{log_b}"),
                (
                    "browser skips unreferenced edits",
                    rc_b_sel == 0
                    and out_b_sel.get("run-all") == "false"
                    and out_b_sel.get("selected-tests") == "0"
                    and out_b_sel.get("skipped-tests") == "2",
                    f"{out_b_sel}\n{log_b_sel}",
                ),
                (
                    "fast catches broken try.sh via assetHashes (not run-all or unskippable)",
                    gt_f_rc != 0
                    and gt_f == ["tests/test_fast.py::test_try_script"]
                    and try_rec.get("unskippable") is False
                    and "deploy/try.sh" in fast_graph.get("assetHashes", {})
                    and rc_f_sel != 0
                    and out_f_sel.get("run-all") == "false"
                    and set(gt_f) <= set(f_failed),
                    f"gt={gt_f} sel={f_failed} rec={try_rec} out={out_f_sel}\n{log_f_sel}",
                ),
                (
                    "browser catches broken imported sibling",
                    gt_b_rc != 0
                    and gt_b == ["tests/test_browser.py::test_uses_sibling"]
                    and rc_b_imp != 0
                    and out_b_imp.get("run-all") == "false"
                    and set(gt_b) <= set(b_imp_failed),
                    f"gt={gt_b} sel={b_imp_failed} out={out_b_imp}\n{log_b_imp}",
                ),
            ],
        )

    # Case 104: newly added unreferenced .py file (negative-import / shadowing) still fails open
    with tempfile.TemporaryDirectory(prefix="sfci-py-split-104-") as td:
        r = Path(td)
        (r / "tests").mkdir()
        (r / "tests" / "test_browser.py").write_text(
            "def test_negative_import():\n"
            "    try:\n"
            "        import sfci_shadow_opt  # type: ignore\n"
            "        val = sfci_shadow_opt.VAL\n"
            "    except ImportError:\n"
            "        val = 'fallback'\n"
            "    assert val == 'fallback'\n"
        )
        _init_git(r)
        rc_rec, _, log_rec = run_action_entry(r, "record", pytest_args="-q --tb=no tests/test_browser.py")
        (r / "sfci_shadow_opt.py").write_text("VAL = 'shadowed'\n")
        gt_rc, gt = gt_pytest(r, "tests/test_browser.py")
        rc_sel, out_sel, log_sel = run_action_entry(r, "select", pytest_args="-q --tb=no tests/test_browser.py")
        sel_failed = parse_pytest_failed(log_sel)
        finish(
            "104. Newly added unreferenced .py file (negative import) still fails open and catches regression",
            [
                ("record", rc_rec == 0, log_rec),
                (
                    "ground truth fails and sfci fails open",
                    gt_rc != 0
                    and gt == ["tests/test_browser.py::test_negative_import"]
                    and rc_sel != 0
                    and out_sel.get("run-all") == "true"
                    and set(gt) <= set(sel_failed),
                    f"gt={gt} sel={sel_failed} out={out_sel}\n{log_sel}",
                ),
            ],
        )

    # Case 105: modified startup/config .py (sitecustomize.py) and unknown non-code (.css) fail open
    # with real non-vacuous ground-truth failures
    with tempfile.TemporaryDirectory(prefix="sfci-py-split-105-") as td:
        r = Path(td)
        (r / "web").mkdir()
        (r / "web" / "app.css").write_text("body { color: black; }\n")
        (r / "sitecustomize.py").write_text("import sys\nsys._sfci_boot_val = 'v1'\n")
        (r / "test_ok.py").write_text(
            "import sys\n"
            "def test_boot_hook():\n"
            "    assert getattr(sys, '_sfci_boot_val', 'missing') == 'v1'\n"
        )
        _init_git(r)
        sc_env = {"PYTHONPATH": str(r)}
        rc_rec, _, log_rec = run_action_entry(r, "record", env_overrides=sc_env)
        (r / "web" / "app.css").write_text("body { color: red; }\n")
        rc_css, out_css, log_css = run_action_entry(r, "select", env_overrides=sc_env)
        subprocess.run(["git", "checkout", "--", "."], cwd=r, check=True)
        (r / "sitecustomize.py").write_text("import sys\nsys._sfci_boot_val = 'v2'\n")
        gt_proc = subprocess.run(
            [PY_BIN, "-m", "pytest", "-q", "--tb=no"],
            cwd=r,
            env={**os.environ, **sc_env},
            capture_output=True,
            text=True,
            check=False,
        )
        gt_sc = parse_pytest_failed((gt_proc.stdout or "") + "\n" + (gt_proc.stderr or ""))
        rc_sc, out_sc, log_sc = run_action_entry(r, "select", env_overrides=sc_env)
        sc_failed = parse_pytest_failed(log_sc)
        finish(
            "105. Modified unknown non-code (.css) and startup hook (sitecustomize.py) still fail open and catch failure",
            [
                ("record", rc_rec == 0, log_rec),
                ("css fails open", rc_css == 0 and out_css.get("run-all") == "true", f"{out_css}\n{log_css}"),
                (
                    "sitecustomize fails open and catches failure",
                    gt_proc.returncode != 0
                    and gt_sc == ["test_ok.py::test_boot_hook"]
                    and rc_sc != 0
                    and out_sc.get("run-all") == "true"
                    and set(gt_sc) <= set(sc_failed),
                    f"gt={gt_sc} sel={sc_failed} out={out_sc}\n{log_sc}",
                ),
            ],
        )

    # Case 106: failing full Python record reports actual collected test count (not 0 / 0 / 0)
    with tempfile.TemporaryDirectory(prefix="sfci-py-split-106-") as td:
        r = Path(td)
        (r / "test_fail_rec.py").write_text(
            "def test_one():\n    assert True\n"
            "def test_two():\n    assert True\n"
            "def test_three():\n    assert 1 == 2\n"
        )
        _init_git(r)
        gt_rc, gt = gt_pytest(r)
        rc_rec, out_rec, log_rec = run_action_entry(
            r,
            "record",
            env_overrides={"GITHUB_EVENT_NAME": "push", "GITHUB_REF": "refs/heads/main"},
        )
        finish(
            "106. Failing full Python record reports real test counts (not 0/0/0) and blocks cache save",
            [
                (
                    "counts and no cache save",
                    gt_rc != 0
                    and gt == ["test_fail_rec.py::test_three"]
                    and rc_rec != 0
                    and out_rec.get("total-tests") == "3"
                    and out_rec.get("selected-tests") == "3"
                    and out_rec.get("skipped-tests") == "0"
                    and out_rec.get("should-save-cache") == "false"
                    and "| record | python | 3 | 3 | 0 (0.0%) |" in log_rec,
                    f"gt={gt} out={out_rec}\n{log_rec}",
                ),
            ],
        )

    # Case 107: symlink retarget, symlink typechange, and chmod +x on .py/.sh fail open (non-vacuous)
    with tempfile.TemporaryDirectory(prefix="sfci-py-split-107-") as td:
        r = Path(td)
        (r / "app").mkdir()
        (r / "app" / "v1.py").write_text("VAL = 'v1'\n")
        (r / "app" / "v2.py").write_text("VAL = 'v2'\n")
        (r / "app" / "impl.py").symlink_to("v1.py")
        (r / "deploy").mkdir()
        (r / "deploy" / "try.sh").write_text("#!/usr/bin/env bash\necho ok\n")
        os.chmod(r / "deploy" / "try.sh", 0o644)
        (r / "test_meta.py").write_text(
            "import os\n"
            "from app import impl\n"
            "def test_impl():\n    assert impl.VAL == 'v1'\n"
            "def test_exec_bit():\n    assert not os.access('deploy/try.sh', os.X_OK)\n"
        )
        _init_git(r)
        rc_rec, _, log_rec = run_action_entry(r, "record")

        # 1) Symlink retarget app/impl.py -> v2.py (git raw mode 120000 -> fails open)
        (r / "app" / "impl.py").unlink()
        (r / "app" / "impl.py").symlink_to("v2.py")
        gt1_rc, gt1 = gt_pytest(r)
        rc1, out1, log1 = run_action_entry(r, "select")
        f1 = parse_pytest_failed(log1)

        # 2) Symlink typechange app/impl.py -> regular file (git raw status T -> fails open)
        subprocess.run(["git", "checkout", "--", "."], cwd=r, check=True)
        (r / "app" / "impl.py").unlink()
        (r / "app" / "impl.py").write_text("VAL = 'regular'\n")
        gt2_rc, gt2 = gt_pytest(r)
        rc2, out2, log2 = run_action_entry(r, "select")
        f2 = parse_pytest_failed(log2)

        # 3) Mode change chmod +x deploy/try.sh (git raw 100644 -> 100755 -> fails open)
        subprocess.run(["git", "checkout", "--", "."], cwd=r, check=True)
        os.chmod(r / "deploy" / "try.sh", 0o755)
        gt3_rc, gt3 = gt_pytest(r)
        rc3, out3, log3 = run_action_entry(r, "select")
        f3 = parse_pytest_failed(log3)

        finish(
            "107. Symlink retarget, symlink typechange, and chmod +x fail open and catch regressions",
            [
                ("record", rc_rec == 0, log_rec),
                (
                    "symlink retarget caught",
                    gt1_rc != 0 and gt1 == ["test_meta.py::test_impl"] and rc1 != 0 and set(gt1) <= set(f1),
                    f"gt={gt1} sel={f1} out={out1}\n{log1}",
                ),
                (
                    "symlink typechange caught",
                    gt2_rc != 0 and gt2 == ["test_meta.py::test_impl"] and rc2 != 0 and set(gt2) <= set(f2),
                    f"gt={gt2} sel={f2} out={out2}\n{log2}",
                ),
                (
                    "chmod +x caught",
                    gt3_rc != 0 and gt3 == ["test_meta.py::test_exec_bit"] and rc3 != 0 and set(gt3) <= set(f3),
                    f"gt={gt3} sel={f3} out={out3}\n{log3}",
                ),
            ],
        )

    # Case 108: unattributed .py reads (pkgutil, ThreadPoolExecutor, linecache, stat size) and
    # pre-loaded pytest plugin (-p myplug) all land in observedUnattributedPaths and catch regressions
    with tempfile.TemporaryDirectory(prefix="sfci-py-split-108-") as td:
        r = Path(td)
        (r / "pkg").mkdir()
        (r / "pkg" / "__init__.py").write_text("")
        (r / "pkg" / "data_mod.py").write_text("X = 1\n")
        (r / "pool_mod.py").write_text("P = 'ok'\n")
        (r / "lc_mod.py").write_text("L = 'line1'\n")
        (r / "sized_mod.py").write_text("S = 1\n")
        (r / "myplug.py").write_text("import decimal\ndecimal.getcontext().prec = 12\n")
        (r / "test_obs.py").write_text(
            "import decimal, linecache, os, pkgutil\n"
            "from concurrent.futures import ThreadPoolExecutor\n"
            "from pathlib import Path\n"
            "def test_pkgutil():\n"
            "    raw = pkgutil.get_data('pkg', 'data_mod.py')\n"
            "    assert raw is not None and b'X = 1' in raw\n"
            "def test_threadpool():\n"
            "    with ThreadPoolExecutor(max_workers=1) as ex:\n"
            "        txt = list(ex.map(Path.read_text, [Path('pool_mod.py')]))[0]\n"
            "    assert 'ok' in txt\n"
            "def test_linecache():\n"
            "    linecache.clearcache()\n"
            "    assert 'line1' in linecache.getline('lc_mod.py', 1)\n"
            "def test_stat_size():\n"
            "    assert os.path.getsize('sized_mod.py') == 6\n"
            "def test_preloaded_plugin():\n"
            "    assert decimal.getcontext().prec == 12\n"
        )
        _init_git(r)
        pargs = "-q --tb=no -p myplug"
        rc_rec, _, log_rec = run_action_entry(r, "record", pytest_args=pargs)
        checks: list[tuple[str, bool, str]] = [("record", rc_rec == 0, log_rec)]
        for rel, new_text, expect_id in (
            ("pkg/data_mod.py", "X = 2\n", "test_obs.py::test_pkgutil"),
            ("pool_mod.py", "P = 'bad'\n", "test_obs.py::test_threadpool"),
            ("lc_mod.py", "L = 'line2'\n", "test_obs.py::test_linecache"),
            ("sized_mod.py", "S = 123456\n", "test_obs.py::test_stat_size"),
            ("myplug.py", "import decimal\ndecimal.getcontext().prec = 28\n", "test_obs.py::test_preloaded_plugin"),
        ):
            subprocess.run(["git", "checkout", "--", "."], cwd=r, check=True)
            (r / rel).write_text(new_text)
            gt_rc, gt = gt_pytest(r, "-p", "myplug")
            rc_s, out_s, log_s = run_action_entry(r, "select", pytest_args=pargs)
            sf = parse_pytest_failed(log_s)
            checks.append(
                (
                    f"catches {rel}",
                    gt_rc != 0 and expect_id in gt and rc_s != 0 and expect_id in sf,
                    f"gt={gt} sel={sf} out={out_s}\n{log_s}",
                )
            )
        finish(
            "108. Unattributed .py reads (pkgutil, ThreadPoolExecutor, linecache, stat) and pre-loaded plugin catch regressions",
            checks,
        )

    # Case 109: kernel-level whole-strace observedRepoPaths catches pytest-hook children,
    # inactive-tracer hooks, pre-loaded plugin file reads, symlink stat targets, scandir
    # DirEntry.stat(), and stays fail-open when strace is disabled.
    with tempfile.TemporaryDirectory(prefix="sfci-py-split-109-") as td:
        r = Path(td)
        (r / "deploy").mkdir()
        (r / "tools").mkdir()
        (r / "scripts").mkdir()
        (r / "deploy" / "setup.sh").write_text("#!/usr/bin/env bash\necho setup-v1\n")
        (r / "deploy" / "v.sh").write_text("v1\n")
        (r / "deploy" / "plug_cfg.sh").write_text("plug-v1\n")
        (r / "tools" / "gen.py").write_text("print('gen-v1')\n")
        (r / "boot.py").write_text("BOOT_VAL = 'boot-v1'\n")
        (r / "target.py").write_text("T = 1\n")
        (r / "link.py").symlink_to("target.py")
        (r / "scripts" / "x.py").write_text("X = 1\n")
        (r / "myplug.py").write_text(
            "from pathlib import Path\n"
            "PLUG_DATA = Path('deploy/plug_cfg.sh').read_text().strip()\n"
        )
        (r / "conftest.py").write_text(
            "import subprocess, sys\n"
            "from pathlib import Path\n"
            "def pytest_configure(config):\n"
            "    sys._sfci_setup = subprocess.check_output(['bash', 'deploy/setup.sh'], text=True).strip()\n"
            "def pytest_sessionstart(session):\n"
            "    sys._sfci_gen = subprocess.check_output([sys.executable, 'tools/gen.py'], text=True).strip()\n"
            "def pytest_runtestloop(session):\n"
            "    import boot\n"
            "    sys._sfci_loop_v = Path('deploy/v.sh').read_text().strip()\n"
            "    sys._sfci_boot = boot.BOOT_VAL\n"
        )
        (r / "test_kernel.py").write_text(
            "import os, sys, myplug\n"
            "def test_setup_hook():\n    assert sys._sfci_setup == 'setup-v1'\n"
            "def test_gen_hook():\n    assert sys._sfci_gen == 'gen-v1'\n"
            "def test_loop_v():\n    assert sys._sfci_loop_v == 'v1'\n"
            "def test_loop_boot():\n    assert sys._sfci_boot == 'boot-v1'\n"
            "def test_plug_data():\n    assert myplug.PLUG_DATA == 'plug-v1'\n"
            "def test_symlink_stat():\n    assert os.path.getsize('link.py') == 6\n"
            "def test_scandir_stat():\n    sizes = [e.stat().st_size for e in os.scandir('scripts') if e.name == 'x.py']\n    assert sizes == [6]\n"
        )
        _init_git(r)
        pargs = "-q --tb=no -p myplug"
        rc_rec, _, log_rec = run_action_entry(r, "record", pytest_args=pargs)
        checks109: list[tuple[str, bool, str]] = [("record", rc_rec == 0, log_rec)]
        for rel, new_text, expect_id in (
            ("deploy/setup.sh", "#!/usr/bin/env bash\necho setup-v2\n", "test_kernel.py::test_setup_hook"),
            ("tools/gen.py", "print('gen-v2')\n", "test_kernel.py::test_gen_hook"),
            ("deploy/v.sh", "v2\n", "test_kernel.py::test_loop_v"),
            ("boot.py", "BOOT_VAL = 'boot-v2'\n", "test_kernel.py::test_loop_boot"),
            ("deploy/plug_cfg.sh", "plug-v2\n", "test_kernel.py::test_plug_data"),
            ("target.py", "T = 123456\n", "test_kernel.py::test_symlink_stat"),
            ("scripts/x.py", "X = 123456\n", "test_kernel.py::test_scandir_stat"),
        ):
            subprocess.run(["git", "checkout", "--", "."], cwd=r, check=True)
            (r / rel).write_text(new_text)
            # Avoid same-second .pyc mtime+size staleness when restoring/rewriting equal-size modules (e.g. boot.py)
            for pyc_dir in r.rglob("__pycache__"):
                shutil.rmtree(pyc_dir, ignore_errors=True)
            gt_rc, gt = gt_pytest(r, "-p", "myplug")
            rc_s, out_s, log_s = run_action_entry(r, "select", pytest_args=pargs)
            sf = parse_pytest_failed(log_s)
            checks109.append(
                (
                    f"catches {rel}",
                    gt_rc != 0 and expect_id in gt and rc_s != 0 and expect_id in sf,
                    f"gt={gt} sel={sf} out={out_s}\n{log_s}",
                )
            )
        # Without strace, a fresh record must not emit observedRepoPaths -> stays fail-open
        subprocess.run(["git", "checkout", "--", "."], cwd=r, check=True)
        shutil.rmtree(r / "__pycache__", ignore_errors=True)
        (r / ".sfci" / "graph.json").unlink(missing_ok=True)
        rc_nostr, _, log_nostr = run_action_entry(r, "record", pytest_args=pargs, disable_strace=True)
        g_nostr = (
            json.loads((r / ".sfci" / "graph.json").read_text(encoding="utf-8"))
            if (r / ".sfci" / "graph.json").exists()
            else None
        )
        checks109.append(
            (
                "no-strace omits observedRepoPaths",
                rc_nostr == 0 and g_nostr is not None and "observedRepoPaths" not in g_nostr,
                log_nostr,
            )
        )
        finish(
            "109. Whole-strace observedRepoPaths catches hook children, inactive hooks, plugin reads, symlink/scandir stats, and omits without strace",
            checks109,
        )

    # Case 110: incremental record never prunes observedRepoPaths when one test drops an import
    with tempfile.TemporaryDirectory(prefix="sfci-py-split-110-") as td:
        r = Path(td)
        (r / "pkg").mkdir()
        (r / "pkg" / "__init__.py").write_text("")
        (r / "pkg" / "x.py").write_text("X = 1\n")
        (r / "test_1.py").write_text("import pkg.x\ndef test_one():\n    assert pkg.x.X == 1\n")
        (r / "test_2.py").write_text(
            "import pkgutil\n"
            "def test_two():\n"
            "    raw = pkgutil.get_data('pkg', 'x.py')\n"
            "    assert raw is not None and b'X = 1' in raw\n"
        )
        _init_git(r)
        push_main = {"GITHUB_EVENT_NAME": "push", "GITHUB_REF": "refs/heads/main"}
        rc0, _, log0 = run_action_entry(r, "auto", env_overrides=push_main)
        # Remove import from test_1 and incrementally record on main
        (r / "test_1.py").write_text("def test_one():\n    assert True\n")
        subprocess.run(["git", "add", "-A"], cwd=r, check=True)
        subprocess.run(["git", "commit", "-q", "-m", "drop import from test_1"], cwd=r, check=True)
        rc1, out1, log1 = run_action_entry(r, "auto", env_overrides=push_main)
        # Now edit pkg/x.py: test_2 MUST still be caught (observedRepoPaths was never pruned)
        (r / "pkg" / "x.py").write_text("X = 2\n")
        gt_rc, gt = gt_pytest(r)
        rc2, out2, log2 = run_action_entry(r, "select")
        f2 = parse_pytest_failed(log2)
        finish(
            "110. Incremental record preserves unpruned observedRepoPaths when a test drops an import",
            [
                ("base record", rc0 == 0, log0),
                ("incremental record", rc1 == 0 and out1.get("run-all") == "false", f"{out1}\n{log1}"),
                (
                    "pkg/x.py edit still catches test_2",
                    gt_rc != 0 and gt == ["test_2.py::test_two"] and rc2 != 0 and "test_2.py::test_two" in f2,
                    f"gt={gt} sel={f2} out={out2}\n{log2}",
                ),
            ],
        )

    # Case 111: warm .pyc (including external PYTHONPYCACHEPREFIX), hook stat of .py, and
    # hook import of a non-editable site-packages copy of a repo package all catch regressions
    with (
        tempfile.TemporaryDirectory(prefix="sfci-py-split-111-") as td,
        tempfile.TemporaryDirectory(prefix="sfci-py-split-111-cache-") as cache_td,
        tempfile.TemporaryDirectory(prefix="sfci-py-split-111-sp-") as sp_td,
    ):
        r = Path(td)
        (r / "tools").mkdir()
        (r / "cfgmod.py").write_text("CFG = 'v1'\n")
        (r / "tools" / "x.py").write_text("X = 1\n")
        (r / "myplug.py").write_text("import cfgmod\nPLUG_CFG = cfgmod.CFG\n")
        (r / "conftest.py").write_text(
            "import os, sys\n"
            "def pytest_sessionstart(session):\n"
            "    sys._sfci_tool_size = os.path.getsize('tools/x.py')\n"
        )
        (r / "test_warm.py").write_text(
            "import sys, myplug\n"
            "def test_warm_pyc_plug():\n    assert myplug.PLUG_CFG == 'v1'\n"
            "def test_hook_stat_py():\n    assert sys._sfci_tool_size == 6\n"
        )
        _init_git(r)
        pargs = "-q --tb=no -p myplug"
        warm_env = {"PYTHONPYCACHEPREFIX": cache_td}
        # Pre-warm bytecode cache in external PYTHONPYCACHEPREFIX before recording
        subprocess.run(
            [PY_BIN, "-m", "pytest", "-q", "-p", "myplug"],
            cwd=r,
            env={**os.environ, **warm_env},
            check=True,
            capture_output=True,
        )
        rc_rec, _, log_rec = run_action_entry(r, "record", env_overrides=warm_env, pytest_args=pargs)
        checks111: list[tuple[str, bool, str]] = [("warm record", rc_rec == 0, log_rec)]
        for rel, new_text, expect_id in (
            ("cfgmod.py", "CFG = 'v2'\n", "test_warm.py::test_warm_pyc_plug"),
            ("tools/x.py", "X = 123456\n", "test_warm.py::test_hook_stat_py"),
        ):
            subprocess.run(["git", "checkout", "--", "."], cwd=r, check=True)
            (r / rel).write_text(new_text)
            gt_proc = subprocess.run(
                [PY_BIN, "-m", "pytest", "-q", "--tb=no", "-p", "myplug"],
                cwd=r,
                env={**os.environ, **warm_env},
                capture_output=True,
                text=True,
                check=False,
            )
            gt = parse_pytest_failed((gt_proc.stdout or "") + "\n" + (gt_proc.stderr or ""))
            rc_s, out_s, log_s = run_action_entry(r, "select", env_overrides=warm_env, pytest_args=pargs)
            sf = parse_pytest_failed(log_s)
            checks111.append(
                (
                    f"catches {rel}",
                    gt_proc.returncode != 0 and expect_id in gt and rc_s != 0 and expect_id in sf,
                    f"gt={gt} sel={sf} out={out_s}\n{log_s}",
                )
            )

        # Non-editable site-packages shadow imported from pytest_configure must omit observedRepoPaths
        r2 = Path(td) / "shadow_repo"
        sp = Path(sp_td) / "site-packages"
        (r2 / "src" / "instpkg").mkdir(parents=True)
        (r2 / "src" / "instpkg" / "__init__.py").write_text("")
        (r2 / "src" / "instpkg" / "core.py").write_text("VAL = 'v1'\n")
        (sp / "instpkg").mkdir(parents=True)
        (sp / "instpkg" / "__init__.py").write_text("")
        (sp / "instpkg" / "core.py").write_text("VAL = 'v1'\n")
        (r2 / "conftest.py").write_text(
            "import sys\n"
            f"sys.path.insert(0, {str(sp)!r})\n"
            "def pytest_configure(config):\n"
            "    import instpkg.core\n"
            "    sys._sfci_inst_val = instpkg.core.VAL\n"
        )
        (r2 / "test_shadow.py").write_text(
            "import sys\n"
            "def test_inst_hook():\n    assert sys._sfci_inst_val == 'v1'\n"
        )
        _init_git(r2)
        rc_s_rec, _, log_s_rec = run_action_entry(r2, "record")
        (r2 / "src" / "instpkg" / "core.py").write_text("VAL = 'v2'\n")
        (sp / "instpkg" / "core.py").write_text("VAL = 'v2'\n")
        gt_sh_rc, gt_sh = gt_pytest(r2)
        rc_sh_sel, out_sh_sel, log_sh_sel = run_action_entry(r2, "select")
        sh_f = parse_pytest_failed(log_sh_sel)
        checks111.append(
            (
                "hook site-packages shadow fails open and catches edit",
                rc_s_rec == 0
                and gt_sh_rc != 0
                and gt_sh == ["test_shadow.py::test_inst_hook"]
                and rc_sh_sel != 0
                and out_sh_sel.get("run-all") == "true"
                and set(gt_sh) <= set(sh_f),
                f"gt={gt_sh} sel={sh_f} out={out_sh_sel}\n{log_sh_sel}",
            )
        )
        finish(
            "111. Warm .pyc (PYTHONPYCACHEPREFIX), hook .py stat, and hook site-packages shadow all catch regressions",
            checks111,
        )

    # Case 112: Python test-body hashing soundness (fixture named test_*, inter-test call, mutable module STATE)
    with tempfile.TemporaryDirectory(prefix="sfci-py-tbody-112-") as td:
        r = Path(td)
        (r / "test_fix.py").write_text(
            "import pytest\n"
            "@pytest.fixture\n"
            "def test_user():\n"
            "    return 'ok'\n"
            "def test_uses(test_user):\n"
            "    assert test_user == 'ok'\n"
        )
        (r / "test_call.py").write_text(
            "def test_a():\n"
            "    return 1\n"
            "def test_b():\n"
            "    assert test_a() == 1\n"
        )
        (r / "test_mut.py").write_text(
            "STATE = {}\n"
            "def test_one():\n"
            "    STATE['k'] = 'ok'\n"
            "    assert STATE['k'] == 'ok'\n"
            "def test_two():\n"
            "    assert STATE.get('k') == 'ok'\n"
        )
        (r / "test_cls_global.py").write_text(
            "class Fake:\n"
            "    rows = []\n"
            "n = 0\n"
            "def bump():\n"
            "    global n\n"
            "    n += 1\n"
            "def test_a():\n"
            "    assert len(Fake.rows) == 0\n"
            "    assert n == 0\n"
            "def test_b():\n"
            "    assert len(Fake.rows) == 0 and n == 0\n"
        )
        _init_git(r)
        rc0, _, log0 = run_action_entry(r, "record")
        checks112: list[tuple[str, bool, str]] = [("record", rc0 == 0, log0)]
        for rel, old, new, expect_id in (
            ("test_fix.py", "return 'ok'", "return 'broken'", "test_fix.py::test_uses"),
            ("test_call.py", "return 1", "return 99", "test_call.py::test_b"),
            ("test_mut.py", "STATE['k'] = 'ok'\n    assert STATE['k'] == 'ok'", "STATE['k'] = 'bad'\n    assert STATE['k'] == 'bad'", "test_mut.py::test_two"),
            ("test_cls_global.py", "assert len(Fake.rows) == 0\n    assert n == 0", "Fake.rows.append(1); bump(); assert len(Fake.rows) == 1", "test_cls_global.py::test_b"),
        ):
            subprocess.run(["git", "checkout", "--", "."], cwd=r, check=True)
            p = r / rel
            p.write_text(p.read_text().replace(old, new, 1))
            gt_rc, gt = gt_pytest(r)
            rc_s, out_s, log_s = run_action_entry(r, "select")
            sf = parse_pytest_failed(log_s)
            checks112.append(
                (
                    f"catches {rel}",
                    gt_rc != 0 and expect_id in gt and rc_s != 0 and expect_id in sf,
                    f"gt={gt} sel={sf} out={out_s}\n{log_s}",
                )
            )
        finish(
            "112. Python test-body hashing catches test_* fixture edits, inter-test calls, and mutable module state",
            checks112,
        )

    # Case 113: Incremental Python record keeps raw testFileHashes and testFileBodies from same revision (revert safe)
    with tempfile.TemporaryDirectory(prefix="sfci-py-inc-rev-113-") as td:
        r = Path(td)
        (r / "app.py").write_text("def val():\n    return 1\n")
        (r / "test_app.py").write_text(
            "from app import val\n"
            "def test_a():\n    assert val() == 1\n"
            "def test_b():\n    assert True\n"
        )
        _init_git(r)
        push_main = {"GITHUB_EVENT_NAME": "push", "GITHUB_REF": "refs/heads/main"}
        rc0, _, log0 = run_action_entry(r, "auto", env_overrides=push_main)
        orig_test = (r / "test_app.py").read_text()
        # Commit 2: update both app.py and test_a to 2, incrementally record on main
        (r / "app.py").write_text("def val():\n    return 2\n")
        (r / "test_app.py").write_text(orig_test.replace("== 1", "== 2"))
        subprocess.run(["git", "add", "-A"], cwd=r, check=True)
        subprocess.run(["git", "commit", "-q", "-m", "bump to 2"], cwd=r, check=True)
        rc1, out1, log1 = run_action_entry(r, "auto", env_overrides=push_main)
        # Commit 3 (working tree): revert ONLY test_app.py back to commit 1 -> test_a MUST fail!
        (r / "test_app.py").write_text(orig_test)
        gt_rc, gt = gt_pytest(r)
        rc2, out2, log2 = run_action_entry(r, "select")
        sf = parse_pytest_failed(log2)
        finish(
            "113. Incremental Python record keeps raw and body hashes atomic so test-file reverts still catch failures",
            [
                ("base record", rc0 == 0, log0),
                ("incremental record", rc1 == 0 and out1.get("run-all") == "false", f"{out1}\n{log1}"),
                (
                    "reverted test_app.py caught",
                    gt_rc != 0 and gt == ["test_app.py::test_a"] and rc2 != 0 and "test_app.py::test_a" in sf,
                    f"gt={gt} sel={sf} out={out2}\n{log2}",
                ),
            ],
        )

    # Case 114: Remote HTTP result cache lookup never transmits secret-bearing parametrized pytest IDs
    with tempfile.TemporaryDirectory(prefix="sfci-py-sec-lookup-114-") as td:
        r = Path(td)
        secret_val = "sfci-super-secret-param-token-998877"
        (r / "mod.py").write_text("def echo(x):\n    return x\n")
        (r / "test_sec.py").write_text(
            "import os, pytest\n"
            "from mod import echo\n"
            "@pytest.mark.parametrize('tok', [os.environ.get('API_SECRET_TOKEN', 'none')])\n"
            "def test_secret_param(tok):\n"
            "    assert echo(tok) == tok\n"
        )
        _init_git(r)
        seen_bodies: list[str] = []

        class CaptureHandler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                n = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(n).decode("utf-8", errors="replace")
                seen_bodies.append(raw)
                self.send_response(200)
                self.send_header("content-type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"entries":[]}')

            def log_message(self, *args):
                pass

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), CaptureHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            env114 = {
                "API_SECRET_TOKEN": secret_val,
                "SFCI_INPUT_RESULT_CACHE_URL": f"http://127.0.0.1:{srv.server_address[1]}",
            }
            rc0, _, log0 = run_action_entry(r, "record", env_overrides=env114)
            (r / "mod.py").write_text("def echo(x):\n    return 'broken'\n")
            gt_rc, gt = gt_pytest(r)  # check with secret env
            gt_proc = subprocess.run(
                [PY_BIN, "-m", "pytest", "-q", "--tb=no"],
                cwd=r,
                env={**os.environ, "API_SECRET_TOKEN": secret_val},
                capture_output=True,
                text=True,
                check=False,
            )
            rc1, out1, log1 = run_action_entry(r, "select", env_overrides=env114)
            leaked = any(secret_val in b for b in seen_bodies)
            finish(
                "114. Remote result cache lookup never transmits secret-bearing parametrized pytest IDs",
                [
                    ("record", rc0 == 0, log0),
                    ("gt fails", gt_proc.returncode != 0, gt_proc.stdout + gt_proc.stderr),
                    ("select fails locally", rc1 != 0, f"{out1}\n{log1}"),
                    ("zero secret transmitted over HTTP", not leaked, f"seen_bodies={seen_bodies}"),
                ],
            )
        finally:
            srv.shutdown()
            srv.server_close()

    # Case 115: Python module-scoped fixture & imported mutable store both catch broken sibling test
    with tempfile.TemporaryDirectory(prefix="sfci-py-shared-115-") as td:
        r = Path(td)
        (r / "store.py").write_text(
            "_val = 0\n"
            "def put(v):\n    global _val\n    _val = v\n"
            "def get():\n    return _val\n"
        )
        (r / "test_store.py").write_text(
            "import store\n"
            "def test_a():\n    store.put(1)\n    assert store.get() == 1\n"
            "def test_b():\n    assert store.get() == 1\n"
        )
        (r / "test_modfix.py").write_text(
            "import pytest\n"
            "@pytest.fixture(scope='module')\n"
            "def buf():\n    return []\n"
            "def test_write(buf):\n    buf.append(1)\n    assert buf == [1]\n"
            "def test_read(buf):\n    assert buf == [1]\n"
        )
        _init_git(r)
        rc0, _, log0 = run_action_entry(r, "record", env_overrides={"SFCI_INPUT_RESULT_CACHE": "false"})
        checks115: list[tuple[str, bool, str]] = [("record", rc0 == 0, log0)]
        for rel, old, new, expect_id in (
            ("test_store.py", "store.put(1)\n    assert store.get() == 1", "store.put(5)\n    assert store.get() == 5", "test_store.py::test_b"),
            ("test_modfix.py", "buf.append(1)\n    assert buf == [1]", "buf.append(2)\n    assert buf == [2]", "test_modfix.py::test_read"),
        ):
            subprocess.run(["git", "checkout", "--", "."], cwd=r, check=True)
            p = r / rel
            p.write_text(p.read_text().replace(old, new, 1))
            gt_rc, gt = gt_pytest(r)
            rc_s, out_s, log_s = run_action_entry(r, "select", env_overrides={"SFCI_INPUT_RESULT_CACHE": "false"})
            sf = parse_pytest_failed(log_s)
            checks115.append(
                (
                    f"catches {rel}",
                    gt_rc != 0 and expect_id in gt and rc_s != 0 and expect_id in sf,
                    f"gt={gt} sel={sf} out={out_s}\n{log_s}",
                )
            )
        finish(
            "115. Python module-scoped fixture and imported mutable store mutations catch broken sibling tests",
            checks115,
        )

    # Case 116: Short 5-character secret token is scrubbed from graph JSON, SQLite, and HTTP payloads
    with tempfile.TemporaryDirectory(prefix="sfci-py-shortsec-116-") as td:
        r = Path(td)
        short_tok = "s3cr5"
        (r / "mod.py").write_text("def echo(x):\n    return x\n")
        (r / "test_short.py").write_text(
            "import os, pytest\n"
            "from mod import echo\n"
            "@pytest.mark.parametrize('tok', [os.environ.get('API_SECRET_TOKEN', 'none')])\n"
            "def test_short_env_tok(tok):\n"
            "    assert echo(tok) == tok\n"
        )
        (r / "test_short_lit.py").write_text(
            "import pytest\n"
            "from mod import echo\n"
            "@pytest.mark.parametrize('tok', ['s3cr5'])\n"
            "def test_short_lit_tok(tok):\n"
            "    assert echo(tok) == tok\n"
        )
        _init_git(r)
        seen_http: list[str] = []

        class CaptureShortHandler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                n = int(self.headers.get("Content-Length", "0"))
                seen_http.append(self.rfile.read(n).decode("utf-8", errors="replace"))
                self.send_response(200)
                self.send_header("content-type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"entries":[]}')

            def log_message(self, *args):
                pass

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), CaptureShortHandler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            env116 = {
                "API_SECRET_TOKEN": short_tok,
                "SFCI_INPUT_RESULT_CACHE_URL": f"http://127.0.0.1:{srv.server_address[1]}",
            }
            rc0, _, log0 = run_action_entry(r, "record", env_overrides=env116)
            graph_txt = (r / ".sfci" / "graph.json").read_text(encoding="utf-8")
            graph_obj = json.loads(graph_txt)
            by_prefix = {t["id"].split("[")[0]: t for t in graph_obj["tests"]}
            t_env = by_prefix.get("test_short.py::test_short_env_tok", {})
            t_lit = by_prefix.get("test_short_lit.py::test_short_lit_tok", {})
            sqlite_path = r / ".sfci" / "results.sqlite"
            sqlite_leaked = sqlite_path.exists() and short_tok.encode() in sqlite_path.read_bytes()
            (r / "mod.py").write_text("def echo(x):\n    return 'broken'\n")
            gt_proc = subprocess.run(
                [PY_BIN, "-m", "pytest", "-q", "--tb=no"],
                cwd=r,
                env={**os.environ, "API_SECRET_TOKEN": short_tok},
                capture_output=True,
                text=True,
                check=False,
            )
            rc1, out1, log1 = run_action_entry(r, "select", env_overrides=env116)
            http_leaked = any(short_tok in b for b in seen_http)
            finish(
                "116. Short 5-character secret token is scrubbed from graph, SQLite, and HTTP payloads and marked redacted-secret",
                [
                    ("record", rc0 == 0, log0),
                    (
                        "graph scrubbed + redacted-secret",
                        short_tok not in graph_txt
                        and "<redacted:" in t_env.get("id", "")
                        and t_env.get("unskippable") is True
                        and "<redacted:" in t_lit.get("id", "")
                        and t_lit.get("unskippable") is True
                        and t_lit.get("unskippableReason") == "redacted-secret",
                        graph_txt,
                    ),
                    ("sqlite clean", not sqlite_leaked, "short token found in results.sqlite"),
                    ("gt fails", gt_proc.returncode != 0, gt_proc.stdout + gt_proc.stderr),
                    ("select catches locally", rc1 != 0, f"{out1}\n{log1}"),
                    ("http clean", not http_leaked, f"seen_http={seen_http}"),
                ],
            )
        finally:
            srv.shutdown()
            srv.server_close()

    # Case 117: Incremental Python record deletes stale testFileBodies when a file becomes undecomposable
    with tempfile.TemporaryDirectory(prefix="sfci-py-stalebody-117-") as td:
        r = Path(td)
        (r / "test_state.py").write_text(
            "def test_a():\n    assert 1 == 1\n"
            "def test_b():\n    assert 2 == 2\n"
        )
        _init_git(r)
        push_main = {"GITHUB_EVENT_NAME": "push", "GITHUB_REF": "refs/heads/main"}
        rc0, _, log0 = run_action_entry(r, "auto", env_overrides=push_main)
        g0 = json.loads((r / ".sfci" / "graph.json").read_text(encoding="utf-8"))
        # Commit 2: add module-level mutable STATE -> file is no longer body-decomposable
        (r / "test_state.py").write_text(
            "STATE = [0]\n"
            "def test_a():\n    STATE[0] = 1\n    assert STATE[0] == 1\n"
            "def test_b():\n    assert STATE[0] == 1\n"
        )
        subprocess.run(["git", "add", "-A"], cwd=r, check=True)
        subprocess.run(["git", "commit", "-q", "-m", "add shared STATE"], cwd=r, check=True)
        rc1, _, log1 = run_action_entry(r, "auto", env_overrides=push_main)
        g1 = json.loads((r / ".sfci" / "graph.json").read_text(encoding="utf-8"))
        # Now edit test_a to break test_b: because stale testFileBodies was removed, both MUST run!
        (r / "test_state.py").write_text(
            "STATE = [0]\n"
            "def test_a():\n    STATE[0] = 9\n    assert STATE[0] == 9\n"
            "def test_b():\n    assert STATE[0] == 1\n"
        )
        gt_rc, gt = gt_pytest(r)
        rc2, out2, log2 = run_action_entry(r, "select")
        sf = parse_pytest_failed(log2)
        finish(
            "117. Incremental Python merge drops stale testFileBodies when a test file becomes undecomposable",
            [
                ("base record has testFileBodies", rc0 == 0 and "test_state.py" in g0.get("testFileBodies", {}), log0),
                ("incremental record drops testFileBodies", rc1 == 0 and "test_state.py" not in g1.get("testFileBodies", {}), f"{g1.get('testFileBodies')}\n{log1}"),
                ("sibling breakage caught", gt_rc != 0 and "test_state.py::test_b" in gt and rc2 != 0 and "test_state.py::test_b" in sf, f"gt={gt} sel={sf} out={out2}\n{log2}"),
            ],
        )

    # Case 118: Python result-cache enabled catches sibling body edit on stateful store.py AND revert cycle
    with tempfile.TemporaryDirectory(prefix="sfci-py-rc-state-118-") as td:
        r = Path(td)
        store_v0 = "_S = []\ndef put(v):\n    _S.append(v)\ndef get():\n    return _S[-1]\n"
        store_v1 = "_S = []\ndef put(v):\n    _S.append(1)\ndef get():\n    return _S[-1]\n"
        test_v0 = (
            "import store\n"
            "def test_a():\n    store.put(1)\n    assert store.get() > 0\n"
            "def test_b():\n    assert store.get() == 1\n"
        )
        test_v1 = test_v0.replace("store.put(1)", "store.put(2)")
        (r / "store.py").write_text(store_v0)
        (r / "test_store.py").write_text(test_v0)
        _init_git(r)
        rc0, _, log0 = run_action_entry(r, "record")
        # 118a: Direct sibling edit with result-cache ENABLED -> test_b MUST NOT cache-hit!
        (r / "test_store.py").write_text(test_v1)
        gt_a_rc, gt_a = gt_pytest(r)
        sel_a_rc, sel_a_out, sel_a_log = run_action_entry(r, "select")
        sel_a_fail = parse_pytest_failed(sel_a_log)
        # 118b: Revert cycle (commit v1 with store_v1 + test_v1, record v1, revert store.py to v0)
        (r / "store.py").write_text(store_v1)
        subprocess.run(["git", "add", "-A"], cwd=r, check=True)
        subprocess.run(["git", "commit", "-q", "-m", "v1"], cwd=r, check=True)
        rc1, _, log1 = run_action_entry(r, "record")
        (r / "store.py").write_text(store_v0)
        gt_b_rc, gt_b = gt_pytest(r)
        sel_b_rc, sel_b_out, sel_b_log = run_action_entry(r, "select")
        sel_b_fail = parse_pytest_failed(sel_b_log)
        finish(
            "118. Python result-cache binds full test file hash on stateful modules (direct edit + revert cycle)",
            [
                ("record v0", rc0 == 0, log0),
                (
                    "direct edit catches test_b with cache on",
                    gt_a_rc != 0
                    and "test_store.py::test_b" in gt_a
                    and sel_a_rc != 0
                    and "test_store.py::test_b" in sel_a_fail
                    and sel_a_out.get("cache-hit-tests") == "0",
                    f"gt={gt_a} sel={sel_a_fail} out={sel_a_out}\n{sel_a_log}",
                ),
                ("record v1", rc1 == 0, log1),
                (
                    "revert cycle catches test_b with cache on",
                    gt_b_rc != 0
                    and "test_store.py::test_b" in gt_b
                    and sel_b_rc != 0
                    and "test_store.py::test_b" in sel_b_fail
                    and sel_b_out.get("cache-hit-tests") == "0",
                    f"gt={gt_b} sel={sel_b_fail} out={sel_b_out}\n{sel_b_log}",
                ),
            ],
        )

    # Case 119: Python stateless check rejects alias (b = box; b.v = v) and default-arg (b=[] / b=box) bypasses
    with tempfile.TemporaryDirectory(prefix="sfci-py-alias-119-") as td:
        r = Path(td)
        (r / "alias_mod.py").write_text(
            "def box():\n    pass\n"
            "def put(v):\n    b = box\n    b.v = v\n"
            "def get():\n    return box.v\n"
        )
        (r / "def_mod.py").write_text(
            "def put(v, b=[]):\n    b.append(v)\n    return len(b)\n"
            "def peek(b=[]):\n    return list(b)\n"
        )
        (r / "def_box.py").write_text(
            "def box():\n    pass\n"
            "def put(v, b=box):\n    b.v = v\n"
            "def get():\n    return box.v\n"
        )
        (r / "test_alias.py").write_text(
            "import alias_mod\n"
            "def test_a():\n    alias_mod.put(1)\n    assert alias_mod.get() == 1\n"
            "def test_b():\n    assert alias_mod.get() == 1\n"
        )
        (r / "test_def_box.py").write_text(
            "import def_box\n"
            "def test_a():\n    def_box.put(1)\n    assert def_box.get() == 1\n"
            "def test_b():\n    assert def_box.get() == 1\n"
        )
        (r / "test_def_list.py").write_text(
            "import def_mod\n"
            "def test_a():\n    assert def_mod.put(1) == 1\n"
            "def test_b():\n    assert def_mod.put(2) == 2\n"
        )
        _init_git(r)
        rc0, _, log0 = run_action_entry(r, "record")
        checks119: list[tuple[str, bool, str]] = [("record", rc0 == 0, log0)]
        for rel, old, new, expect_id in (
            ("test_alias.py", "alias_mod.put(1)\n    assert alias_mod.get() == 1", "alias_mod.put(5)\n    assert alias_mod.get() == 5", "test_alias.py::test_b"),
            ("test_def_box.py", "def_box.put(1)\n    assert def_box.get() == 1", "def_box.put(5)\n    assert def_box.get() == 5", "test_def_box.py::test_b"),
            ("test_def_list.py", "assert def_mod.put(1) == 1", "assert def_mod.put(1) == 1 and def_mod.put(9) == 2", "test_def_list.py::test_b"),
        ):
            subprocess.run(["git", "checkout", "--", "."], cwd=r, check=True)
            p = r / rel
            p.write_text(p.read_text().replace(old, new, 1))
            gt_rc, gt = gt_pytest(r)
            rc_s, out_s, log_s = run_action_entry(r, "select")
            sf = parse_pytest_failed(log_s)
            checks119.append(
                (
                    f"catches {rel}",
                    gt_rc != 0 and expect_id in gt and rc_s != 0 and expect_id in sf,
                    f"gt={gt} sel={sf} out={out_s}\n{log_s}",
                )
            )
        finish(
            "119. Python stateless AST check rejects alias and default-parameter mutations with cache on",
            checks119,
        )

    # Case 120: Python random.seed body-level state caught (cache off + cache on) AND API_KEY=test saves graph cleanly
    with tempfile.TemporaryDirectory(prefix="sfci-py-rand-floor-120-") as td:
        r = Path(td)
        (r / "test_rand.py").write_text(
            "import random\n"
            "def test_a():\n    random.seed(1)\n    assert True\n"
            "def test_b():\n    assert 0.13 < random.random() < 0.14\n"
        )
        _init_git(r)
        rc0, _, log0 = run_action_entry(r, "record")
        (r / "test_rand.py").write_text(
            "import random\n"
            "def test_a():\n    random.seed(2)\n    assert True\n"
            "def test_b():\n    assert 0.13 < random.random() < 0.14\n"
        )
        gt_rc, gt = gt_pytest(r)
        sel_off_rc, sel_off_out, sel_off_log = run_action_entry(
            r, "select", env_overrides={"SFCI_INPUT_RESULT_CACHE": "false"}
        )
        sel_on_rc, sel_on_out, sel_on_log = run_action_entry(r, "select")

        # Sub-check: API_KEY=test (4 chars) does NOT block saving graph JSON or break skipping
        r2 = Path(td) / "api_key_repo"
        r2.mkdir()
        (r2 / "calc.py").write_text("def add(a, b):\n    return a + b\n")
        (r2 / "test_calc.py").write_text(
            "from calc import add\n"
            "def test_add():\n    assert add(1, 2) == 3\n"
        )
        _init_git(r2)
        env_key = {"API_KEY": "test"}
        rc_k0, _, log_k0 = run_action_entry(r2, "record", env_overrides=env_key)
        graph_saved = (r2 / ".sfci" / "graph.json").is_file()
        rc_k1, out_k1, log_k1 = run_action_entry(r2, "select", env_overrides=env_key)
        finish(
            "120. Python random.seed state fails open (cache off/on) and API_KEY=test saves graph cleanly",
            [
                ("record random", rc0 == 0, log0),
                (
                    "random.seed caught cache-off",
                    gt_rc != 0
                    and "test_rand.py::test_b" in gt
                    and sel_off_rc != 0
                    and "test_rand.py::test_b" in parse_pytest_failed(sel_off_log),
                    f"gt={gt} out={sel_off_out}\n{sel_off_log}",
                ),
                (
                    "random.seed caught cache-on",
                    sel_on_rc != 0
                    and "test_rand.py::test_b" in parse_pytest_failed(sel_on_log)
                    and sel_on_out.get("cache-hit-tests") == "0",
                    f"out={sel_on_out}\n{sel_on_log}",
                ),
                (
                    "API_KEY=test saves graph and skips cleanly",
                    rc_k0 == 0
                    and graph_saved
                    and rc_k1 == 0
                    and out_k1.get("run-all") == "false"
                    and out_k1.get("selected-tests") == "0",
                    f"saved={graph_saved} out={out_k1}\n{log_k0}\n{log_k1}",
                ),
            ],
        )

    return failures


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run the full sfci adversarial gauntlet (Python 120 + Python+Playwright E2E 24 + TS/Node+Playwright E2E 27 + TypeScript 72 + Rust 33 = 276 cases)."
    )
    parser.add_argument(
        "--skip-rust",
        action="store_true",
        help="Skip the Rust gauntlet (local Python/TypeScript-only iteration). CI must never pass this flag.",
    )
    args = parser.parse_args(argv)
    service_state = {"http_body": b"ok-v1", "tcp_body": b"pong-v1\n"}

    class HttpHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(service_state["http_body"])

        def log_message(self, *args):
            pass

    class TcpHandler(socketserver.StreamRequestHandler):
        def handle(self):
            while True:
                line = self.rfile.readline()
                if not line:
                    break
                self.wfile.write(service_state["tcp_body"])
                self.wfile.flush()

    class ThreadedTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
        allow_reuse_address = True
        daemon_threads = True

    http_server = socketserver.TCPServer(("127.0.0.1", 0), HttpHandler)
    http_port = http_server.server_address[1]
    threading.Thread(target=http_server.serve_forever, daemon=True).start()

    tcp_server = ThreadedTCPServer(("127.0.0.1", 0), TcpHandler)
    tcp_port = tcp_server.server_address[1]
    threading.Thread(target=tcp_server.serve_forever, daemon=True).start()

    try:
        with tempfile.TemporaryDirectory(prefix="sfci-gauntlet-py-") as td:
            root = Path(td)
            create_battle_repo(root, http_port, tcp_port)
            subprocess.check_call(["git", "init", "-q"], cwd=str(root))
            subprocess.check_call(["git", "config", "user.email", "sfci@example.com"], cwd=str(root))
            subprocess.check_call(["git", "config", "user.name", "sfci"], cwd=str(root))
            subprocess.check_call(["git", "add", "."], cwd=str(root))
            subprocess.check_call(["git", "commit", "-q", "-m", "baseline"], cwd=str(root))

            gt_rc, gt_base_fail = run_pytest_ground_truth(root)
            assert gt_rc == 0 and gt_base_fail == [], f"Baseline tests failed: {gt_base_fail}"

            # Record baseline graph through the REAL action-entry.ts + pytest_sfci path
            rc_rec, rec_out, rec_logs = run_action_entry(root, "record")
            assert rc_rec == 0, f"Record failed: {rec_logs}"
            graph_path = root / ".sfci" / "graph.json"
            raw_graph_text = graph_path.read_text(encoding="utf-8")

            # Assert zero plaintext HMAC key leak!
            assert GAUNTLET_HMAC_KEY not in raw_graph_text, "Plaintext SFCI_HMAC_KEY leaked into graph.json!"
            assert '"envHmacKey"' not in raw_graph_text, "Legacy envHmacKey field found in graph.json!"
            baseline_graph = json.loads(raw_graph_text)
            assert baseline_graph["envSnapshot"].get("SFCI_OPT_FLAG") is None and "SFCI_OPT_FLAG" in baseline_graph["envSnapshot"]
            # Collection would leak "." into every test, so check one that runs before any child
            # process: a Python 3.14 pool worker legitimately lists the repo root to import.
            table = baseline_graph["stringTable"]
            first = next(t for t in baseline_graph["tests"] if t["name"] == "test_util_0")
            assert "." not in [table[i] for i in first["dirReads"]], "pytest collection leaked dirReads '.'"

            orig_files: dict[Path, bytes | str] = {}
            for p in root.rglob("*"):
                if ".git" in p.parts or ".sfci" in p.parts or ".pytest_cache" in p.parts or "__pycache__" in p.parts:
                    continue
                if p.is_symlink():
                    orig_files[p.relative_to(root)] = f"__SYMLINK__:{os.readlink(p)}"
                elif p.is_file():
                    orig_files[p.relative_to(root)] = p.read_bytes()

            def reset_repo():
                for p in list(root.rglob("*")):
                    if ".git" in p.parts or ".sfci" in p.parts:
                        continue
                    if (p.is_file() or p.is_symlink()) and p.relative_to(root) not in orig_files:
                        p.unlink()
                for rel, data in orig_files.items():
                    target = root / rel
                    target.parent.mkdir(parents=True, exist_ok=True)
                    if isinstance(data, str) and data.startswith("__SYMLINK__:"):
                        if target.is_symlink() or target.exists():
                            target.unlink()
                        target.symlink_to(data.split(":", 1)[1])
                    else:
                        if target.is_symlink():
                            target.unlink()
                        target.write_bytes(data)
                graph_path.write_text(raw_graph_text, encoding="utf-8")
                service_state["http_body"] = b"ok-v1"
                service_state["tcp_body"] = b"pong-v1\n"
                for k in ("SFCI_GAUNTLET_MODE", "SFCI_BOOT_TIER", "SFCI_OPT_FLAG", "SFCI_BYTES_FLAG"):
                    os.environ.pop(k, None)

            def edit(rel: str, old: str, new: str):
                p = root / rel
                txt = p.read_text()
                assert old in txt, f"Pattern {old!r} not in {rel}"
                p.write_text(txt.replace(old, new, 1))

            def mutate_sqlite():
                con = sqlite3.connect(root / "data" / "app.db")
                con.execute("UPDATE kv SET v = 'beta' WHERE k = 'mode'")
                con.commit()
                con.close()

            def retarget_symlink():
                link = root / "config" / "active.json"
                link.unlink()
                link.symlink_to("v2.json")

            def write_stale_commit_graph():
                g2 = copy.deepcopy(baseline_graph)
                g2["baseCommit"] = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef"
                graph_path.write_text(json.dumps(g2, indent=2), encoding="utf-8")

            def write_non_vacuous_tostring_graph():
                # Non-vacuous Case 38: strip util_0 from test_util_0 and leave ONLY unmapped `toString`,
                # then edit util_0 so full changes while util_0 isn't in test_util_0's edges -> ONLY
                # Object.hasOwn unmapped-symbol fail-open can select test_util_0!
                g2 = copy.deepcopy(baseline_graph)
                for t in g2["tests"]:
                    if t["id"] == "test_suite.py::test_util_0":
                        t["functions"] = ["app/utils.py::toString"]
                graph_path.write_text(json.dumps(g2, indent=2), encoding="utf-8")
                edit("app/utils.py", "return x + 0", "return x + 123")

            def write_requirements_subdir():
                (root / "requirements").mkdir(exist_ok=True)
                (root / "requirements" / "base.txt").write_text("pytest==9.2.0\n")

            def write_corrupt_v2_cache():
                graph_path.write_text('{"version": 2}', encoding="utf-8")

            # (name, expect_fail, mutate_fn, env_override, min_skip_pct, hmac_key_override, expect_run_all)
            cases = [
                ("01. Comment + whitespace edit only", False, lambda: edit("app/utils.py", "return x + 0", "# benign\n    return x + 0  # ok"), None, 70.0, GAUNTLET_HMAC_KEY, False),
                ("02. Single function bug in 10-fn utils.py (util_3)", True, lambda: edit("app/utils.py", "return x + 3", "return x + 999"), None, 70.0, GAUNTLET_HMAC_KEY, False),
                ("03. Dynamic getattr reflection target bug (util_4)", True, lambda: edit("app/utils.py", "return x + 4", "return x + 888"), None, 70.0, GAUNTLET_HMAC_KEY, False),
                ("04. Module-level constant mutation (TAX_RATE)", True, lambda: edit("app/utils.py", "TAX_RATE = 0.08", "TAX_RATE = 0.15"), None, None, GAUNTLET_HMAC_KEY, False),
                ("05. Decorator wrapper bug (double_wrapper)", True, lambda: edit("app/utils.py", "return fn(x) * 2", "return fn(x) * 3"), None, None, GAUNTLET_HMAC_KEY, False),
                ("06. Closure factory arg mutation (make_adder)", True, lambda: edit("app/utils.py", "add_five = make_adder(5)", "add_five = make_adder(9)"), None, None, GAUNTLET_HMAC_KEY, False),
                ("07. Default parameter value mutation (mult=2->4)", True, lambda: edit("app/utils.py", "def default_arg_fn(x, mult=2):", "def default_arg_fn(x, mult=4):"), None, None, GAUNTLET_HMAC_KEY, False),
                ("08. Subclass method override added (FastEngine.score)", True, lambda: edit("app/models.py", "class FastEngine(BaseEngine):\n    pass", "class FastEngine(BaseEngine):\n    def score(self, x): return x * 99"), None, None, GAUNTLET_HMAC_KEY, False),
                ("09. Exception base class changed (ValueError->RuntimeError)", True, lambda: edit("app/models.py", "class DomainError(ValueError):", "class DomainError(RuntimeError):"), None, None, GAUNTLET_HMAC_KEY, False),
                ("10. Barrel re-export swap (algo_v1->algo_v2)", True, lambda: edit("app/barrel.py", "algo_v1 as active_algo", "algo_v2 as active_algo"), None, None, GAUNTLET_HMAC_KEY, False),
                ("11. Import-time plugin body mutated (p_alpha)", True, lambda: edit("app/plugins.py", "return x + 1", "return x + 7"), None, 70.0, GAUNTLET_HMAC_KEY, False),
                ("12. Import-time second plugin added (p_beta)", True, lambda: (root / "app" / "plugins.py").write_text((root / "app" / "plugins.py").read_text() + "\n@register\ndef p_beta(x): return x + 2\n"), None, None, GAUNTLET_HMAC_KEY, False),
                ("13. Import-time JSON config read at boot (config/boot.json)", True, lambda: (root / "config" / "boot.json").write_text(json.dumps({"banner": "v2"})), None, None, GAUNTLET_HMAC_KEY, False),
                ("14. Import-time env var read at boot (SFCI_BOOT_TIER)", True, lambda: None, {"SFCI_BOOT_TIER": "pro"}, None, GAUNTLET_HMAC_KEY, False),
                ("15. Runtime JSON config mutated (config/rates.json)", True, lambda: (root / "config" / "rates.json").write_text(json.dumps({"tax": 0.25})), None, 70.0, GAUNTLET_HMAC_KEY, False),
                ("16. Runtime env var mutated (SFCI_GAUNTLET_MODE)", True, lambda: None, {"SFCI_GAUNTLET_MODE": "staging"}, 70.0, GAUNTLET_HMAC_KEY, False),
                ("17. Negative dependency: new SQL migration in migrations/", True, lambda: (root / "migrations" / "002_add.sql").write_text("ALTER TABLE t ADD c INT;"), None, 70.0, GAUNTLET_HMAC_KEY, False),
                ("18. External localhost HTTP service mutated (no files changed)", True, lambda: service_state.__setitem__("http_body", b"broken-v2"), None, 70.0, GAUNTLET_HMAC_KEY, False),
                ("19. Registration body edit (registry.register mutated)", True, lambda: edit("app/registry.py", "HANDLERS.append(fn)", "HANDLERS.append(lambda x: fn(x) + 100)"), None, None, GAUNTLET_HMAC_KEY, False),
                ("20. lru_cache warmed by earlier test (lru_helper mutated)", True, lambda: edit("app/utils.py", "return n * 10", "return n * 99"), None, 70.0, GAUNTLET_HMAC_KEY, False),
                ("21. Pooled socket reuse (TCP server mutated)", True, lambda: service_state.__setitem__("tcp_body", b"broken-tcp\n"), None, 70.0, GAUNTLET_HMAC_KEY, False),
                ("22. @property added to class method (PropBox.val)", True, lambda: edit("app/models.py", "class PropBox:\n    def val(self):", "class PropBox:\n    @property\n    def val(self):"), None, None, GAUNTLET_HMAC_KEY, False),
                ("23. @dataclass(frozen=True) class decorator mutated", True, lambda: edit("app/models.py", "@dataclass(frozen=False)", "@dataclass(frozen=True)"), None, None, GAUNTLET_HMAC_KEY, False),
                ("24. metaclass keyword mutated (MetaA->MetaB)", True, lambda: edit("app/models.py", "class Tagged(metaclass=MetaA):", "class Tagged(metaclass=MetaB):"), None, None, GAUNTLET_HMAC_KEY, False),
                ("25. @route method decorator mutated (/v1->/v2)", True, lambda: edit("app/models.py", "@route('/v1')", "@route('/v2')"), None, None, GAUNTLET_HMAC_KEY, False),
                ("26. PY_RESUME generator body mutated", True, lambda: edit("app/utils.py", "yield i * 10", "yield i * 99"), None, None, GAUNTLET_HMAC_KEY, False),
                ("27. Duplicate def reorder (dup_fn)", True, lambda: edit("app/utils.py", "def dup_fn():\n    return 1\n\ndef dup_fn():\n    return 2", "def dup_fn():\n    return 2\n\ndef dup_fn():\n    return 1"), None, 70.0, GAUNTLET_HMAC_KEY, False),
                ("28. Path.exists() negative dep (config/feature.flag created)", True, lambda: (root / "config" / "feature.flag").write_text("on"), None, 70.0, GAUNTLET_HMAC_KEY, False),
                ("29. Symlink retarget (config/active.json -> v2.json)", True, retarget_symlink, None, 70.0, GAUNTLET_HMAC_KEY, False),
                ("30. sqlite3.connect local DB mutated (data/app.db)", True, mutate_sqlite, None, 70.0, GAUNTLET_HMAC_KEY, False),
                ("31. os.system subprocess external state mutated", True, lambda: (root / "config" / "os_fail.flag").write_text("fail"), None, None, GAUNTLET_HMAC_KEY, False),
                ("32. ProcessPoolExecutor worker mutated (pool_worker)", True, lambda: edit("app/utils.py", "return n * n", "return n * n + 1"), None, 70.0, GAUNTLET_HMAC_KEY, False),
                ("33. async def helper mutated (async_calc)", True, lambda: edit("app/utils.py", "return x + 50", "return x + 999"), None, 70.0, GAUNTLET_HMAC_KEY, False),
                ("34. Brand-new test file added (test_brand_new.py)", True, lambda: (root / "test_brand_new.py").write_text("def test_new_failing(): assert 1 == 2\n"), None, 70.0, GAUNTLET_HMAC_KEY, False),
                ("35. New test added in existing file (test_suite.py)", True, lambda: (root / "test_suite.py").write_text((root / "test_suite.py").read_text() + "\ndef test_added_fail(): assert 2 == 3\n"), None, None, GAUNTLET_HMAC_KEY, False),
                ("36. Stale baseCommit fails open (isolated, run-all=true)", False, write_stale_commit_graph, None, None, GAUNTLET_HMAC_KEY, True),
                ("37. JSON unset env key (null -> set SFCI_OPT_FLAG)", True, lambda: None, {"SFCI_OPT_FLAG": "break"}, 70.0, GAUNTLET_HMAC_KEY, False),
                ("38. Object.prototype method name (non-vacuous toString fail-open)", True, write_non_vacuous_tostring_graph, None, 70.0, GAUNTLET_HMAC_KEY, False),
                ("39. Session-scoped fixture helper mutated (both tests caught)", True, lambda: edit("app/conftest_helper.py", "return 777", "return 888"), None, 70.0, GAUNTLET_HMAC_KEY, False),
                ("40. conftest.py import-time helper mutated (load_initial_conftests)", True, lambda: edit("app/conftest_helper.py", "return 'conftest-v1'", "return 'conftest-v2'"), None, None, GAUNTLET_HMAC_KEY, False),
                ("41. src/ layout lazy import mutated (src/mylib/core.py)", True, lambda: edit("src/mylib/core.py", "MAGIC = 42", "MAGIC = 99"), None, None, GAUNTLET_HMAC_KEY, False),
                ("42. os.environb bytes env key mutated (SFCI_BYTES_FLAG)", True, lambda: None, {"SFCI_BYTES_FLAG": "on"}, 70.0, GAUNTLET_HMAC_KEY, False),
                ("43. Unrecognized requirements/base.txt fails open (isolated, run-all=true)", False, write_requirements_subdir, None, None, GAUNTLET_HMAC_KEY, True),
                ("44. Corrupt {\"version\": 2} cache fails open (isolated, run-all=true)", False, write_corrupt_v2_cache, None, None, GAUNTLET_HMAC_KEY, True),
                ("45. Missing SFCI_HMAC_KEY marks env-reading tests affected", True, lambda: None, {"SFCI_GAUNTLET_MODE": "staging"}, None, None, False),
                ("46. global singleton warmed by test_a and asserted by test_b", True, lambda: edit("app/singleton.py", "_CFG = 'ready-v1'", "_CFG = 'broken-v2'"), None, 70.0, GAUNTLET_HMAC_KEY, False),
                ("47. Function-local importlib.import_module cached in sys.modules", True, lambda: edit("app/lazy_mod.py", "LAZY_CONST = 11", "LAZY_CONST = 99"), None, 70.0, GAUNTLET_HMAC_KEY, False),
                ("48. request.getfixturevalue() on cached session fixture", True, lambda: edit("app/conftest_helper.py", "return 777", "return 999"), None, 70.0, GAUNTLET_HMAC_KEY, False),
                ("49. conftest.py::pytest_runtest_setup hook body edit fails open", True, lambda: edit("conftest.py", "def pytest_runtest_setup(item):\n    pass", "def pytest_runtest_setup(item):\n    raise RuntimeError('hook broken')"), None, None, GAUNTLET_HMAC_KEY, True),
                ("50. Inspected function __doc__ mutation", True, lambda: edit("app/documented.py", '"""v1 endpoint docs"""', '"""v2 endpoint docs"""'), None, None, GAUNTLET_HMAC_KEY, False),
            ]

            failed_cases = 0
            missed_tests_total = 0
            vacuous_cases = 0
            precision_failures = 0
            repro_failures = 0

            for name, expect_fail, mutate, env_ov, min_skip, hmac_ov, expect_run_all in cases:
                reset_repo()
                mutate()
                gt_rc, gt_failed_list = run_pytest_ground_truth(root, env_overrides=env_ov)
                gt_failed = set(gt_failed_list)
                if expect_fail and (gt_rc == 0 or not gt_failed):
                    vacuous_cases += 1
                    failed_cases += 1
                    print(f"VACUOUS    | expected ground-truth failure but 0 failed | {name}")
                    continue

                sel_rc, outputs, sel_logs = run_action_entry(root, "select", env_overrides=env_ov, hmac_key=hmac_ov)
                sel_failed = set(parse_pytest_failed(sel_logs))
                total_c = int(outputs.get("total-tests") or len(baseline_graph["tests"]))
                sel_c = int(outputs.get("selected-tests") or total_c)
                skip_pct = float(outputs.get("skip-pct") or 0.0)
                run_all_out = outputs.get("run-all") == "true"

                missed = sorted(gt_failed - sel_failed) if expect_fail else []
                repro_ok = (sel_rc != 0 and len(missed) == 0) if expect_fail else (sel_rc == 0)
                run_all_ok = (not expect_run_all) or (run_all_out and sel_c == total_c)
                precision_ok = min_skip is None or skip_pct >= min_skip

                if not precision_ok:
                    precision_failures += 1
                if not repro_ok or not run_all_ok:
                    repro_failures += 1

                case_passed = repro_ok and run_all_ok and precision_ok
                if not case_passed:
                    failed_cases += 1
                    missed_tests_total += len(missed)

                if case_passed:
                    status = "PASS"
                elif missed:
                    status = f"MISS({len(missed)})"
                elif not run_all_ok:
                    status = f"NO_RUNALL({outputs.get('run-all')})"
                elif not repro_ok:
                    status = f"NO_REPRO(rc={sel_rc})"
                else:
                    status = f"PREC(<{min_skip:.0f}%)"

                print(
                    f"{status:10s} | fail={len(gt_failed):2d} | sel={sel_c:2d}/{total_c:2d} "
                    f"(skip {skip_pct:5.1f}%) | {name}"
                )

            reset_repo()
            failed_cases += run_standalone_python_council3_cases()
            failed_cases += run_standalone_python_council4_cases()
            # Children inherit the ambient env, and a secret-like variable there correctly makes
            # them unskippable. Drop those so results do not depend on the developer's shell.
            with mock.patch.dict(os.environ):
                for key in [k for k in os.environ if is_secret_env_key(k)]:
                    del os.environ[key]
                failed_cases += run_standalone_python_subprocess_cases()
                failed_cases += run_standalone_python_incremental_cases()
                failed_cases += run_standalone_python_review2_cases()
                failed_cases += run_standalone_python_split_job_cases()

            total_py = len(cases) + 7 + 27 + 6 + 5 + 7 + 18
            print(
                f"\nPY SUMMARY: {total_py - failed_cases}/{total_py} cases passed "
                f"(failed_cases={failed_cases}, missed_tests={missed_tests_total}, "
                f"vacuous={vacuous_cases}, repro_failures={repro_failures}, precision_failures={precision_failures}).\n"
            )

            # Run the 24-case Python + Playwright adversarial E2E gauntlet (hard-fails if Playwright/Chromium missing)
            py_e2e_failed = run_py_e2e_cases(PY_BIN)
            py_e2e_total = EXPECTED_PY_E2E_CASES
            py_e2e_passed = max(0, py_e2e_total - py_e2e_failed)
            print(
                f"\nPY E2E SUMMARY: {py_e2e_passed}/{py_e2e_total} cases passed "
                f"(failed_cases={py_e2e_failed}).\n"
            )

            # Run the 20-case TS/Node @playwright/test adversarial E2E gauntlet (hard-fails if tools/browsers missing)
            ts_e2e_failed = run_ts_e2e_cases()
            ts_e2e_total = EXPECTED_TS_E2E_CASES
            ts_e2e_passed = max(0, ts_e2e_total - ts_e2e_failed)
            print(
                f"\nTS E2E SUMMARY: {ts_e2e_passed}/{ts_e2e_total} cases passed "
                f"(failed_cases={ts_e2e_failed}).\n"
            )

            # Run the TypeScript / Vitest V8 end-to-end gauntlet
            ts_env = dict(os.environ)
            ts_env.setdefault("SFCI_INPUT_PYTHON_BIN", PY_BIN)
            ts_proc = subprocess.run(
                ["node", str(TS_GAUNTLET)], env=ts_env, capture_output=True, text=True, check=False
            )
            if ts_proc.stdout:
                print(ts_proc.stdout, end="")
            if ts_proc.stderr:
                print(ts_proc.stderr, end="", file=sys.stderr)
            ts_match = re.search(r"TS SUMMARY: (\d+)/(\d+) cases passed", ts_proc.stdout)
            ts_passed = int(ts_match.group(1)) if ts_match else 0
            ts_total = int(ts_match.group(2)) if ts_match else 0
            ts_ok = ts_proc.returncode == 0 and ts_match is not None and ts_passed == ts_total == EXPECTED_TS_CASES
            if not ts_ok:
                print(
                    f"\nTS gauntlet did not pass cleanly (exit={ts_proc.returncode}, "
                    f"parsed={ts_passed}/{ts_total}, expected={EXPECTED_TS_CASES}/{EXPECTED_TS_CASES})."
                )

            # Run the Rust / Cargo end-to-end gauntlet (required unless --skip-rust was passed)
            rust_passed = 0
            rust_total = 0
            rust_ok = True
            if args.skip_rust:
                print("\nRUST SUMMARY: skipped via --skip-rust (not counted in the combined total).")
            elif shutil.which("cargo") is None:
                rust_total = EXPECTED_RUST_CASES
                rust_ok = False
                print(
                    f"\nRUST SUMMARY: 0/{EXPECTED_RUST_CASES} cases passed. "
                    "cargo not found on PATH, so the Rust gauntlet cannot run. "
                    "Install a Rust toolchain or pass --skip-rust for local Python/TypeScript-only iteration."
                )
            elif not RUST_GAUNTLET.exists():
                rust_total = EXPECTED_RUST_CASES
                rust_ok = False
                print(f"\nRUST SUMMARY: 0/{EXPECTED_RUST_CASES} cases passed. Rust gauntlet not found at {RUST_GAUNTLET}.")
            else:
                try:
                    rust_proc = subprocess.run(
                        ["node", str(RUST_GAUNTLET)], capture_output=True, text=True, check=False
                    )
                except FileNotFoundError:
                    rust_total = EXPECTED_RUST_CASES
                    rust_ok = False
                    print("\nRUST SUMMARY: node not found on PATH, so the Rust gauntlet cannot run.")
                else:
                    if rust_proc.stdout:
                        print(rust_proc.stdout, end="")
                    if rust_proc.stderr:
                        print(rust_proc.stderr, end="", file=sys.stderr)
                    rust_match = re.search(r"Rust Gauntlet Summary: (\d+)/(\d+) passed", rust_proc.stdout)
                    rust_passed = int(rust_match.group(1)) if rust_match else 0
                    rust_total = int(rust_match.group(2)) if rust_match else EXPECTED_RUST_CASES
                    rust_ok = (
                        rust_proc.returncode == 0
                        and rust_match is not None
                        and rust_passed == rust_total == EXPECTED_RUST_CASES
                    )
                    if not rust_ok:
                        print(
                            f"\nRust gauntlet did not pass cleanly (exit={rust_proc.returncode}, "
                            f"parsed={rust_passed}/{rust_total}, expected={EXPECTED_RUST_CASES}/{EXPECTED_RUST_CASES})."
                        )

            py_passed = total_py - failed_cases
            combined_passed = py_passed + py_e2e_passed + ts_e2e_passed + ts_passed + rust_passed
            combined_total = total_py + py_e2e_total + ts_e2e_total + ts_total + rust_total
            print(
                f"\nCOMBINED SUMMARY: {combined_passed}/{combined_total} cases passed "
                f"(Python {py_passed}/{total_py}, Python E2E {py_e2e_passed}/{py_e2e_total}, "
                f"TS E2E {ts_e2e_passed}/{ts_e2e_total}, "
                f"TypeScript {ts_passed}/{ts_total}, "
                f"Rust {rust_passed}/{rust_total}"
                f"{', skipped via --skip-rust' if args.skip_rust else ''})."
            )
            totals_ok = (
                total_py == EXPECTED_PY_CASES
                and py_e2e_total == EXPECTED_PY_E2E_CASES
                and ts_e2e_total == EXPECTED_TS_E2E_CASES
                and ts_total == EXPECTED_TS_CASES
                and (args.skip_rust or rust_total == EXPECTED_RUST_CASES)
            )
            if not totals_ok:
                print(
                    f"Case totals drifted from expectations (Python={total_py}/{EXPECTED_PY_CASES}, "
                    f"Python E2E={py_e2e_total}/{EXPECTED_PY_E2E_CASES}, "
                    f"TS E2E={ts_e2e_total}/{EXPECTED_TS_E2E_CASES}, "
                    f"TypeScript={ts_total}/{EXPECTED_TS_CASES}, Rust={rust_total}/{EXPECTED_RUST_CASES})."
                )
            return 0 if (failed_cases == 0 and py_e2e_failed == 0 and ts_e2e_failed == 0 and ts_ok and rust_ok and totals_ok) else 1
    finally:
        http_server.shutdown()
        tcp_server.shutdown()


if __name__ == "__main__":
    raise SystemExit(main())
