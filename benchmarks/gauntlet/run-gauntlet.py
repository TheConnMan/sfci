#!/usr/bin/env python3
"""
sfci Adversarial Battle-Test Gauntlet (Python) - 18 subtle, realistic bugs.

Every bug case asserts that ground truth ACTUALLY fails (no vacuous passes!) and
runs Python with PYTHONDONTWRITEBYTECODE=1 so sub-second edits never hit stale .pyc files.
"""
from __future__ import annotations

import http.server
import json
import os
import socketserver
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

ADAPTER_DIR = Path(__file__).resolve().parents[2] / "src" / "adapters" / "python"
sys.path.insert(0, str(ADAPTER_DIR))

from runner import select_via_cli  # noqa: E402


def create_battle_repo(root: Path, port: int) -> None:
    (root / "app").mkdir(parents=True)
    (root / "config").mkdir()
    (root / "migrations").mkdir()
    (root / "requirements.txt").write_text("requests==2.31.0\n")
    (root / "config" / "rates.json").write_text(json.dumps({"tax": 0.08}))
    (root / "config" / "boot.json").write_text(json.dumps({"banner": "v1"}))
    (root / "migrations" / "001_init.sql").write_text("CREATE TABLE t (id INT);")

    (root / "app" / "__init__.py").write_text("")

    (root / "app" / "utils.py").write_text(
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
        + "\n".join(f"def util_{i}(x):\n    return x + {i}\n" for i in range(10))
    )

    (root / "app" / "models.py").write_text(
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

    # Import-time config + env read (executes BEFORE any test function starts!)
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
        "import json, os, urllib.request\n"
        "from pathlib import Path\n"
        "\n"
        "def read_tax_json(root_dir):\n"
        "    return json.loads((Path(root_dir) / 'config' / 'rates.json').read_text())['tax']\n"
        "\n"
        "def read_mode_env():\n"
        "    return os.environ.get('SFCI_GAUNTLET_MODE', 'prod')\n"
        "\n"
        "def count_migrations(root_dir):\n"
        "    return len([e for e in os.listdir(Path(root_dir) / 'migrations') if e.endswith('.sql')])\n"
        "\n"
        f"def fetch_external_service():\n"
        f"    with urllib.request.urlopen('http://127.0.0.1:{port}/status', timeout=2) as r:\n"
        f"        return r.read().decode()\n"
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
        "def test_subclass_dispatch(): assert models.run_engine(3) == 30\n"
        "def test_exception_hierarchy():\n"
        "    try:\n"
        "        models.trigger_error()\n"
        "        assert False\n"
        "    except ValueError:\n"
        "        pass\n"
        "def test_barrel_reexport(): assert barrel.active_algo(5) == 105\n"
        "def test_import_time_registry(): assert registry.run_all(5) == [6]\n"
        "def test_boot_config(): assert boot_cfg.get_boot_info() == ('v1', 'free')\n"
        "def test_json_config(): assert io_ops.read_tax_json(ROOT) == 0.08\n"
        "def test_env_var(): assert io_ops.read_mode_env() == 'prod'\n"
        "def test_dir_migrations(): assert io_ops.count_migrations(ROOT) == 1\n"
        "def test_external_http(): assert io_ops.fetch_external_service() == 'ok-v1'\n"
    )


def run_ground_truth_subprocess(root: Path, env_overrides: dict[str, str] | None = None) -> list[str]:
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    if env_overrides:
        env.update(env_overrides)
    code = (
        "import json, test_suite\n"
        "failed = []\n"
        "for name in sorted(dir(test_suite)):\n"
        "    if not name.startswith('test_'): continue\n"
        "    try:\n"
        "        getattr(test_suite, name)()\n"
        "    except Exception:\n"
        "        failed.append(f'test_suite.py::{name}')\n"
        "print(json.dumps(failed))\n"
    )
    out = subprocess.check_output([sys.executable, "-c", code], cwd=str(root), env=env, text=True)
    return json.loads(out)


def record_baseline_subprocess(root: Path) -> dict:
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    # Install tracer BEFORE importing test_suite so import-time IO/env/dir reads are captured!
    code = (
        f"import importlib, json, sys; from pathlib import Path\n"
        f"sys.path.insert(0, {str(ADAPTER_DIR)!r})\n"
        f"from runner import PythonTracer\n"
        f"tracer = PythonTracer(Path({str(root)!r}))\n"
        f"g = tracer.record_module('test_suite', 'test_suite.py')\n"
        f"print(json.dumps(g))\n"
    )
    out = subprocess.check_output([sys.executable, "-c", code], cwd=str(root), env=env, text=True)
    return json.loads(out)


def main() -> int:
    service_state = {"body": b"ok-v1"}

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(service_state["body"])
        def log_message(self, *args):
            pass

    server = socketserver.TCPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()

    try:
        with tempfile.TemporaryDirectory(prefix="sfci-gauntlet-py-") as td:
            root = Path(td)
            create_battle_repo(root, port)
            subprocess.check_call(["git", "init", "-q"], cwd=str(root))
            subprocess.check_call(["git", "config", "user.email", "sfci@example.com"], cwd=str(root))
            subprocess.check_call(["git", "config", "user.name", "sfci"], cwd=str(root))
            subprocess.check_call(["git", "add", "."], cwd=str(root))
            subprocess.check_call(["git", "commit", "-q", "-m", "baseline"], cwd=str(root))
            assert run_ground_truth_subprocess(root) == []

            graph = record_baseline_subprocess(root)
            total_tests = len(graph["tests"])
            orig_files = {
                p.relative_to(root): p.read_bytes()
                for p in root.rglob("*")
                if p.is_file() and ".git" not in p.parts
            }

            def reset_repo():
                for p in list(root.rglob("*")):
                    if p.is_file() and ".git" not in p.parts and p.relative_to(root) not in orig_files:
                        p.unlink()
                for rel, data in orig_files.items():
                    (root / rel).write_bytes(data)
                service_state["body"] = b"ok-v1"
                os.environ.pop("SFCI_GAUNTLET_MODE", None)
                os.environ.pop("SFCI_BOOT_TIER", None)

            def edit(rel: str, old: str, new: str):
                p = root / rel
                txt = p.read_text()
                assert old in txt, f"Pattern {old!r} not in {rel}"
                p.write_text(txt.replace(old, new, 1))

            # (name, expect_gt_fail, mutate_fn, env_override)
            cases = [
                ("01. Comment + whitespace edit only", False, lambda: edit("app/utils.py", "return x + 0", "# benign\n    return x + 0  # ok"), None),
                ("02. Single function bug in 10-fn utils.py (util_3)", True, lambda: edit("app/utils.py", "return x + 3", "return x + 999"), None),
                ("03. Dynamic getattr reflection target bug (util_4)", True, lambda: edit("app/utils.py", "return x + 4", "return x + 888"), None),
                ("04. Module-level constant mutation (TAX_RATE)", True, lambda: edit("app/utils.py", "TAX_RATE = 0.08", "TAX_RATE = 0.15"), None),
                ("05. Decorator wrapper bug (double_wrapper)", True, lambda: edit("app/utils.py", "return fn(x) * 2", "return fn(x) * 3"), None),
                ("06. Closure factory arg mutation (make_adder)", True, lambda: edit("app/utils.py", "add_five = make_adder(5)", "add_five = make_adder(9)"), None),
                ("07. Default parameter value mutation (mult=2->4)", True, lambda: edit("app/utils.py", "def default_arg_fn(x, mult=2):", "def default_arg_fn(x, mult=4):"), None),
                ("08. Subclass method override added (FastEngine.score)", True, lambda: edit("app/models.py", "class FastEngine(BaseEngine):\n    pass", "class FastEngine(BaseEngine):\n    def score(self, x): return x * 99"), None),
                ("09. Exception base class changed (ValueError->RuntimeError)", True, lambda: edit("app/models.py", "class DomainError(ValueError):", "class DomainError(RuntimeError):"), None),
                ("10. Barrel re-export swap (algo_v1->algo_v2)", True, lambda: edit("app/barrel.py", "algo_v1 as active_algo", "algo_v2 as active_algo"), None),
                ("11. Import-time plugin body mutated (p_alpha)", True, lambda: edit("app/plugins.py", "return x + 1", "return x + 7"), None),
                ("12. Import-time second plugin added (p_beta)", True, lambda: (root / "app" / "plugins.py").write_text((root / "app" / "plugins.py").read_text() + "\n@register\ndef p_beta(x): return x + 2\n"), None),
                ("13. Import-time JSON config read at boot (config/boot.json)", True, lambda: (root / "config" / "boot.json").write_text(json.dumps({"banner": "v2"})), None),
                ("14. Import-time env var read at boot (SFCI_BOOT_TIER)", True, lambda: os.environ.__setitem__("SFCI_BOOT_TIER", "pro"), {"SFCI_BOOT_TIER": "pro"}),
                ("15. Runtime JSON config mutated (config/rates.json)", True, lambda: (root / "config" / "rates.json").write_text(json.dumps({"tax": 0.25})), None),
                ("16. Runtime env var mutated (SFCI_GAUNTLET_MODE)", True, lambda: os.environ.__setitem__("SFCI_GAUNTLET_MODE", "staging"), {"SFCI_GAUNTLET_MODE": "staging"}),
                ("17. Negative dependency: new SQL migration in migrations/", True, lambda: (root / "migrations" / "002_add.sql").write_text("ALTER TABLE t ADD c INT;"), None),
                ("18. External localhost HTTP service mutated (no files changed!)", True, lambda: service_state.__setitem__("body", b"broken-v2"), None),
            ]

            missed_total = 0
            vacuous = 0
            for name, expect_fail, mutate, env_ov in cases:
                reset_repo()
                mutate()
                gt_failed = set(run_ground_truth_subprocess(root, env_ov))
                if expect_fail and not gt_failed:
                    vacuous += 1
                    print(f"VACUOUS | expected ground-truth failure but 0 failed! | {name}")
                    continue
                plan = select_via_cli(graph, root, env_overrides=env_ov)
                selected = {s["testId"] for s in plan["selected"]}
                missed = sorted(gt_failed - selected)
                missed_total += len(missed)
                skip_pct = round((total_tests - len(selected)) / total_tests * 100, 1)
                status = "PASS" if not missed else f"FAIL({missed})"
                print(
                    f"{status:6s} | fail={len(gt_failed):2d} | sel={len(selected):2d}/{total_tests} "
                    f"(skip {skip_pct:5.1f}%) | {name}"
                )

            reset_repo()
            print(f"\nSUMMARY: {len(cases) - missed_total - vacuous}/{len(cases)} passed 100% recall (missed={missed_total}, vacuous={vacuous}).")
            return 0 if (missed_total == 0 and vacuous == 0) else 1
    finally:
        server.shutdown()


if __name__ == "__main__":
    raise SystemExit(main())
