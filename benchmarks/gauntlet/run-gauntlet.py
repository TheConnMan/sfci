#!/usr/bin/env python3
"""
sfci Adversarial Battle-Test Gauntlet (Python 36 cases + TypeScript 7 cases = 43 cases).

Every bug case:
  1. Asserts ground truth ACTUALLY fails in a fresh process (no vacuous passes)
  2. Runs selection through the single canonical TypeScript CLI (src/cli.ts)
  3. Executes ONLY the selected subset in a fresh process to prove it reproduces every failure
  4. Enforces precision floors so "run everything" cannot pass
  5. Counts failed cases separately from missed test IDs
"""
from __future__ import annotations

import copy
import http.server
import json
import os
import socketserver
import sqlite3
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

ADAPTER_DIR = Path(__file__).resolve().parents[2] / "src" / "adapters" / "python"
TS_GAUNTLET = Path(__file__).resolve().parent / "run-ts-gauntlet.ts"
sys.path.insert(0, str(ADAPTER_DIR))

from runner import select_via_cli  # noqa: E402


def create_battle_repo(root: Path, http_port: int, tcp_port: int) -> None:
    (root / "app").mkdir(parents=True)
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
        "import os\n"
        "from pathlib import Path\n"
        "import app.plugins\n"
        "from app import utils, models, barrel, registry, io_ops, boot_cfg\n"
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
        "async def test_async_calc(): assert (await utils.async_calc(5)) == 55\n"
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
        "def test_dir_migrations(): assert io_ops.count_migrations(ROOT) == 1\n"
        "def test_path_exists_neg(): assert io_ops.has_feature_flag(ROOT) is False\n"
        "def test_symlink_cfg(): assert io_ops.read_symlink_config(ROOT) == 'v1'\n"
        "def test_sqlite_read(): assert io_ops.read_sqlite_mode(ROOT) == 'alpha'\n"
        "def test_os_system(): assert io_ops.run_os_system_check(ROOT) is True\n"
        "def test_process_pool(): assert io_ops.run_process_pool(6) == 36\n"
        "def test_external_http(): assert io_ops.fetch_external_service() == 'ok-v1'\n"
        "def test_pool_1_open(): assert io_ops.pooled_tcp_ping() == 'pong-v1'\n"
        "def test_pool_2_reuse(): assert io_ops.pooled_tcp_ping() == 'pong-v1'\n"
    )


def discover_python_tests(root: Path) -> list[dict]:
    """Discover all test_* functions across test_*.py files."""
    code = (
        "import ast, json\n"
        "from pathlib import Path\n"
        "out = []\n"
        "for p in sorted(Path('.').glob('test_*.py')):\n"
        "    tree = ast.parse(p.read_text())\n"
        "    for node in tree.body:\n"
        "        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name.startswith('test_'):\n"
        "            out.append({'id': f'{p.name}::{node.name}', 'file': p.name, 'name': node.name})\n"
        "print(json.dumps(out))\n"
    )
    out = subprocess.check_output([sys.executable, "-c", code], cwd=str(root), text=True)
    return json.loads(out)


def run_tests_subprocess(
    root: Path,
    only_ids: list[str] | None = None,
    env_overrides: dict[str, str] | None = None,
) -> list[str]:
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    if env_overrides:
        env.update(env_overrides)
    code = (
        "import asyncio, importlib, inspect, json, sys\n"
        "from pathlib import Path\n"
        "only = json.loads(sys.argv[1]) if sys.argv[1] != 'ALL' else None\n"
        "only_set = set(only) if only is not None else None\n"
        "failed = []\n"
        "for p in sorted(Path('.').glob('test_*.py')):\n"
        "    mod_name = p.stem\n"
        "    if only_set is not None and not any(tid.startswith(p.name + '::') for tid in only_set):\n"
        "        continue\n"
        "    mod = importlib.import_module(mod_name)\n"
        "    for name in sorted(dir(mod)):\n"
        "        if not name.startswith('test_'): continue\n"
        "        tid = f'{p.name}::{name}'\n"
        "        if only_set is not None and tid not in only_set:\n"
        "            continue\n"
        "        fn = getattr(mod, name)\n"
        "        try:\n"
        "            if inspect.iscoroutinefunction(fn):\n"
        "                asyncio.run(fn())\n"
        "            else:\n"
        "                res = fn()\n"
        "                if inspect.iscoroutine(res):\n"
        "                    asyncio.run(res)\n"
        "        except Exception:\n"
        "            failed.append(tid)\n"
        "print(json.dumps(failed))\n"
    )
    arg = json.dumps(sorted(only_ids)) if only_ids is not None else "ALL"
    out = subprocess.check_output([sys.executable, "-c", code, arg], cwd=str(root), env=env, text=True)
    return json.loads(out)


def record_baseline_subprocess(root: Path) -> dict:
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    code = (
        f"import json, sys; from pathlib import Path\n"
        f"sys.path.insert(0, {str(ADAPTER_DIR)!r})\n"
        f"from runner import PythonTracer\n"
        f"tracer = PythonTracer(Path({str(root)!r}))\n"
        f"g = tracer.record_module('test_suite', 'test_suite.py')\n"
        f"print(json.dumps(g))\n"
    )
    out = subprocess.check_output([sys.executable, "-c", code], cwd=str(root), env=env, text=True)
    return json.loads(out)


def main() -> int:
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

            baseline_fail = run_tests_subprocess(root)
            assert baseline_fail == [], f"Baseline tests failed: {baseline_fail}"

            # Roundtrip graph through JSON to prove null sentinels survive serialization
            graph = json.loads(json.dumps(record_baseline_subprocess(root)))
            assert graph["envSnapshot"].get("SFCI_OPT_FLAG") is None and "SFCI_OPT_FLAG" in graph["envSnapshot"]
            total_tests = len(graph["tests"])

            orig_files: dict[Path, bytes | str] = {}
            for p in root.rglob("*"):
                if ".git" in p.parts:
                    continue
                if p.is_symlink():
                    orig_files[p.relative_to(root)] = f"__SYMLINK__:{os.readlink(p)}"
                elif p.is_file():
                    orig_files[p.relative_to(root)] = p.read_bytes()

            def reset_repo():
                for p in list(root.rglob("*")):
                    if ".git" in p.parts:
                        continue
                    if (p.is_file() or p.is_symlink()) and p.relative_to(root) not in orig_files:
                        p.unlink()
                for rel, data in orig_files.items():
                    target = root / rel
                    if isinstance(data, str) and data.startswith("__SYMLINK__:"):
                        if target.is_symlink() or target.exists():
                            target.unlink()
                        target.symlink_to(data.split(":", 1)[1])
                    else:
                        if target.is_symlink():
                            target.unlink()
                        target.write_bytes(data)
                service_state["http_body"] = b"ok-v1"
                service_state["tcp_body"] = b"pong-v1\n"
                for k in ("SFCI_GAUNTLET_MODE", "SFCI_BOOT_TIER", "SFCI_OPT_FLAG"):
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

            def stale_commit_graph(g: dict) -> dict:
                g2 = copy.deepcopy(g)
                g2["baseCommit"] = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef"
                return g2

            def object_proto_graph(g: dict) -> dict:
                g2 = copy.deepcopy(g)
                for t in g2["tests"]:
                    if t["id"] == "test_suite.py::test_util_0":
                        t["functions"].append("app/utils.py::toString")
                return g2

            # (name, expect_fail, mutate_fn, env_override, min_skip_pct, graph_transform)
            cases = [
                ("01. Comment + whitespace edit only", False, lambda: edit("app/utils.py", "return x + 0", "# benign\n    return x + 0  # ok"), None, 70.0, None),
                ("02. Single function bug in 10-fn utils.py (util_3)", True, lambda: edit("app/utils.py", "return x + 3", "return x + 999"), None, 70.0, None),
                ("03. Dynamic getattr reflection target bug (util_4)", True, lambda: edit("app/utils.py", "return x + 4", "return x + 888"), None, 70.0, None),
                ("04. Module-level constant mutation (TAX_RATE)", True, lambda: edit("app/utils.py", "TAX_RATE = 0.08", "TAX_RATE = 0.15"), None, None, None),
                ("05. Decorator wrapper bug (double_wrapper)", True, lambda: edit("app/utils.py", "return fn(x) * 2", "return fn(x) * 3"), None, None, None),
                ("06. Closure factory arg mutation (make_adder)", True, lambda: edit("app/utils.py", "add_five = make_adder(5)", "add_five = make_adder(9)"), None, None, None),
                ("07. Default parameter value mutation (mult=2->4)", True, lambda: edit("app/utils.py", "def default_arg_fn(x, mult=2):", "def default_arg_fn(x, mult=4):"), None, None, None),
                ("08. Subclass method override added (FastEngine.score)", True, lambda: edit("app/models.py", "class FastEngine(BaseEngine):\n    pass", "class FastEngine(BaseEngine):\n    def score(self, x): return x * 99"), None, None, None),
                ("09. Exception base class changed (ValueError->RuntimeError)", True, lambda: edit("app/models.py", "class DomainError(ValueError):", "class DomainError(RuntimeError):"), None, None, None),
                ("10. Barrel re-export swap (algo_v1->algo_v2)", True, lambda: edit("app/barrel.py", "algo_v1 as active_algo", "algo_v2 as active_algo"), None, None, None),
                ("11. Import-time plugin body mutated (p_alpha)", True, lambda: edit("app/plugins.py", "return x + 1", "return x + 7"), None, 70.0, None),
                ("12. Import-time second plugin added (p_beta)", True, lambda: (root / "app" / "plugins.py").write_text((root / "app" / "plugins.py").read_text() + "\n@register\ndef p_beta(x): return x + 2\n"), None, None, None),
                ("13. Import-time JSON config read at boot (config/boot.json)", True, lambda: (root / "config" / "boot.json").write_text(json.dumps({"banner": "v2"})), None, None, None),
                ("14. Import-time env var read at boot (SFCI_BOOT_TIER)", True, lambda: None, {"SFCI_BOOT_TIER": "pro"}, None, None),
                ("15. Runtime JSON config mutated (config/rates.json)", True, lambda: (root / "config" / "rates.json").write_text(json.dumps({"tax": 0.25})), None, 70.0, None),
                ("16. Runtime env var mutated (SFCI_GAUNTLET_MODE)", True, lambda: None, {"SFCI_GAUNTLET_MODE": "staging"}, 70.0, None),
                ("17. Negative dependency: new SQL migration in migrations/", True, lambda: (root / "migrations" / "002_add.sql").write_text("ALTER TABLE t ADD c INT;"), None, 70.0, None),
                ("18. External localhost HTTP service mutated (no files changed)", True, lambda: service_state.__setitem__("http_body", b"broken-v2"), None, 70.0, None),
                ("19. Registration body edit (registry.register mutated)", True, lambda: edit("app/registry.py", "HANDLERS.append(fn)", "HANDLERS.append(lambda x: fn(x) + 100)"), None, None, None),
                ("20. lru_cache warmed by earlier test (lru_helper mutated)", True, lambda: edit("app/utils.py", "return n * 10", "return n * 99"), None, 70.0, None),
                ("21. Pooled socket reuse (TCP server mutated)", True, lambda: service_state.__setitem__("tcp_body", b"broken-tcp\n"), None, 70.0, None),
                ("22. @property added to class method (PropBox.val)", True, lambda: edit("app/models.py", "class PropBox:\n    def val(self):", "class PropBox:\n    @property\n    def val(self):"), None, None, None),
                ("23. @dataclass(frozen=True) class decorator mutated", True, lambda: edit("app/models.py", "@dataclass(frozen=False)", "@dataclass(frozen=True)"), None, None, None),
                ("24. metaclass keyword mutated (MetaA->MetaB)", True, lambda: edit("app/models.py", "class Tagged(metaclass=MetaA):", "class Tagged(metaclass=MetaB):"), None, None, None),
                ("25. @route method decorator mutated (/v1->/v2)", True, lambda: edit("app/models.py", "@route('/v1')", "@route('/v2')"), None, None, None),
                ("26. PY_RESUME generator body mutated", True, lambda: edit("app/utils.py", "yield i * 10", "yield i * 99"), None, None, None),
                ("27. Duplicate def reorder (dup_fn)", True, lambda: edit("app/utils.py", "def dup_fn():\n    return 1\n\ndef dup_fn():\n    return 2", "def dup_fn():\n    return 2\n\ndef dup_fn():\n    return 1"), None, 70.0, None),
                ("28. Path.exists() negative dep (config/feature.flag created)", True, lambda: (root / "config" / "feature.flag").write_text("on"), None, 70.0, None),
                ("29. Symlink retarget (config/active.json -> v2.json)", True, retarget_symlink, None, 70.0, None),
                ("30. sqlite3.connect local DB mutated (data/app.db)", True, mutate_sqlite, None, 70.0, None),
                ("31. os.system subprocess external state mutated", True, lambda: (root / "config" / "os_fail.flag").write_text("fail"), None, 70.0, None),
                ("32. ProcessPoolExecutor worker mutated (pool_worker)", True, lambda: edit("app/utils.py", "return n * n", "return n * n + 1"), None, 70.0, None),
                ("33. async def test helper mutated (async_calc)", True, lambda: edit("app/utils.py", "return x + 50", "return x + 999"), None, 70.0, None),
                ("34. Brand-new test file added (test_brand_new.py)", True, lambda: (root / "test_brand_new.py").write_text("def test_new_failing(): assert 1 == 2\n"), None, 70.0, None),
                ("35. New test added in existing file (test_suite.py)", True, lambda: (root / "test_suite.py").write_text((root / "test_suite.py").read_text() + "\ndef test_added_fail(): assert 2 == 3\n"), None, None, None),
                ("36. Stale baseCommit fails open (all tests run)", True, lambda: edit("app/utils.py", "return x + 3", "return x + 777"), None, None, stale_commit_graph),
                ("37. JSON unset env key (null -> set SFCI_OPT_FLAG)", True, lambda: None, {"SFCI_OPT_FLAG": "break"}, 70.0, None),
                ("38. Object.prototype method name (toString unmapped fail-open)", True, lambda: edit("app/utils.py", "return x + 0", "return x + 123"), None, 70.0, object_proto_graph),
            ]

            failed_cases = 0
            missed_tests_total = 0
            vacuous_cases = 0
            precision_failures = 0
            repro_failures = 0

            for name, expect_fail, mutate, env_ov, min_skip, g_xform in cases:
                reset_repo()
                mutate()
                discovered = discover_python_tests(root)
                cur_total = len(discovered)
                gt_failed = set(run_tests_subprocess(root, only_ids=None, env_overrides=env_ov))
                if expect_fail and not gt_failed:
                    vacuous_cases += 1
                    failed_cases += 1
                    print(f"VACUOUS    | expected ground-truth failure but 0 failed | {name}")
                    continue

                active_graph = g_xform(graph) if g_xform else graph
                plan = select_via_cli(active_graph, root, discovered_tests=discovered, env_overrides=env_ov)
                selected = {s["testId"] for s in plan["selected"]}
                missed = sorted(gt_failed - selected)
                skip_pct = round((cur_total - len(selected)) / cur_total * 100, 1)

                # Execute ONLY the selected subset in a fresh process to verify it reproduces every failure
                subset_repro_ok = True
                if expect_fail:
                    if not selected:
                        subset_repro_ok = False
                    else:
                        sub_failed = set(run_tests_subprocess(root, only_ids=sorted(selected), env_overrides=env_ov))
                        subset_repro_ok = gt_failed.issubset(sub_failed)

                precision_ok = min_skip is None or skip_pct >= min_skip
                if not precision_ok:
                    precision_failures += 1
                if not subset_repro_ok:
                    repro_failures += 1

                case_passed = (len(missed) == 0) and subset_repro_ok and precision_ok
                if not case_passed:
                    failed_cases += 1
                    missed_tests_total += len(missed)

                if case_passed:
                    status = "PASS"
                elif missed:
                    status = f"MISS({len(missed)})"
                elif not subset_repro_ok:
                    status = "NO_REPRO"
                else:
                    status = f"PREC(<{min_skip:.0f}%)"

                print(
                    f"{status:10s} | fail={len(gt_failed):2d} | sel={len(selected):2d}/{cur_total} "
                    f"(skip {skip_pct:5.1f}%) | {name}"
                )

            reset_repo()
            print(
                f"\nPY SUMMARY: {len(cases) - failed_cases}/{len(cases)} cases passed "
                f"(failed_cases={failed_cases}, missed_tests={missed_tests_total}, "
                f"vacuous={vacuous_cases}, repro_failures={repro_failures}, precision_failures={precision_failures}).\n"
            )

            # Also run the TypeScript / Vitest V8 gauntlet
            ts_proc = subprocess.run(["node", str(TS_GAUNTLET)], check=False)
            return 0 if (failed_cases == 0 and ts_proc.returncode == 0) else 1
    finally:
        http_server.shutdown()
        tcp_server.shutdown()


if __name__ == "__main__":
    raise SystemExit(main())
