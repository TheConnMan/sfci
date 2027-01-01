#!/usr/bin/env python3
"""
Shared helpers for Python+Playwright and TS/Node+Playwright adversarial E2E gauntlets.

Centralizes environment scrubbing, git setup, graph decoding, file edits/resetting,
config fail-open reason assertions, and non-vacuous ground-truth selection checks so
neither gauntlet duplicates invariants or drops the non-empty failure guard.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, Callable

SFCI_ROOT = Path(__file__).resolve().parents[2]
ACTION_ENTRY = SFCI_ROOT / "src" / "action-entry.ts"
CLI_ENTRY = SFCI_ROOT / "src" / "cli.ts"
PY_ADAPTER_DIR = SFCI_ROOT / "src" / "adapters" / "python"

if str(PY_ADAPTER_DIR) not in sys.path:
    sys.path.insert(0, str(PY_ADAPTER_DIR))

from sfci_py.runner import is_secret_env_key  # noqa: E402


def real_node_bin() -> str:
    """Resolve the real node binary path so shim wrappers do not shift PATH between record and select."""
    try:
        out = subprocess.check_output(
            ["node", "-e", "process.stdout.write(process.execPath)"],
            text=True,
            timeout=5,
        )
        if out and Path(out).is_file():
            return out
    except Exception:
        pass
    return "node"


NODE_BIN = real_node_bin()


def clean_base_env(
    *,
    extra_bins: tuple[str, ...] = (),
    extra_env: dict[str, str] | None = None,
) -> dict[str, str]:
    """Build a deterministic CI-like environment without unrelated host secrets."""
    keep_keys = (
        "PATH",
        "HOME",
        "USER",
        "LANG",
        "LC_ALL",
        "TMPDIR",
        "TEMP",
        "TMP",
        "XDG_CACHE_HOME",
        "PLAYWRIGHT_BROWSERS_PATH",
        "LD_LIBRARY_PATH",
        "SFCI_DEBUG_TAINT",
    )
    env = {k: os.environ[k] for k in keep_keys if k in os.environ}
    node_dir = str(Path(NODE_BIN).parent)
    cur_path = env.get("PATH", "")
    parts = [*extra_bins]
    if not parts and cur_path.startswith(node_dir + os.pathsep):
        parts.append(cur_path)
    else:
        parts.append(node_dir)
        if cur_path:
            parts.append(cur_path)
    env["PATH"] = os.pathsep.join(parts)
    for k in list(env):
        if is_secret_env_key(k):
            env.pop(k, None)
    if extra_env:
        env.update(extra_env)
    return env


def init_git(
    root: Path,
    *,
    gitignore: str | None = None,
    branch: str | None = None,
) -> None:
    if gitignore is not None:
        (root / ".gitignore").write_text(gitignore, encoding="utf-8")
    init_cmd = ["git", "init", "-q"]
    if branch:
        init_cmd.extend(["-b", branch])
    subprocess.check_call(init_cmd, cwd=str(root))
    subprocess.check_call(["git", "config", "user.email", "sfci@example.com"], cwd=str(root))
    subprocess.check_call(["git", "config", "user.name", "sfci"], cwd=str(root))
    subprocess.check_call(["git", "add", "."], cwd=str(root))
    subprocess.check_call(["git", "commit", "-q", "-m", "baseline"], cwd=str(root))


def clear_pycache(root: Path) -> None:
    for pc in list(root.rglob("__pycache__")):
        if ".git" in pc.parts:
            continue
        shutil.rmtree(pc, ignore_errors=True)


def decode_graph_tests(graph: dict[str, Any]) -> dict[str, dict[str, Any]]:
    st = graph.get("stringTable", [])

    def dec(vals: Any) -> set[str]:
        if not vals:
            return set()
        out: set[str] = set()
        for item in vals:
            if isinstance(item, int) and 0 <= item < len(st):
                out.add(str(st[item]))
            elif isinstance(item, str):
                out.add(item)
        return out

    result: dict[str, dict[str, Any]] = {}
    for t in graph.get("tests", []):
        result[t["id"]] = {
            "id": t["id"],
            "file": t.get("file", ""),
            "name": t.get("name", ""),
            "modules": dec(t.get("modules")),
            "functions": dec(t.get("functions")),
            "assets": dec(t.get("assets")),
            "envKeys": dec(t.get("envKeys")),
            "dirReads": dec(t.get("dirReads")),
            "dbReads": dec(t.get("dbReads")),
            "dbWrites": dec(t.get("dbWrites")),
            "mutates": dec(t.get("mutates")),
            "unskippable": bool(t.get("unskippable", False)),
            "unskippableReason": t.get("unskippableReason"),
        }
    return result


def find_test(decoded: dict[str, dict[str, Any]], substr: str) -> dict[str, Any] | None:
    for tid, rec in decoded.items():
        if substr in tid:
            return rec
    return None


def edit_file(root: Path, rel: str, old: str, new: str, *, clear_py: bool = False) -> None:
    p = root / rel
    txt = p.read_text(encoding="utf-8")
    assert old in txt, f"Pattern {old!r} not found in {rel}"
    p.write_text(txt.replace(old, new, 1), encoding="utf-8")
    if clear_py:
        clear_pycache(root)


def make_resetter(
    root: Path,
    graph_path: Path,
    raw_graph_text: str,
    *,
    ignore_parts: tuple[str, ...] = (".git", ".sfci"),
    clear_py: bool = False,
) -> Callable[[], None]:
    orig_files: dict[Path, bytes] = {}
    for p in root.rglob("*"):
        if any(part in ignore_parts for part in p.parts):
            continue
        if p.is_file():
            orig_files[p.relative_to(root)] = p.read_bytes()

    def reset() -> None:
        for p in list(root.rglob("*")):
            if any(part in ignore_parts for part in p.parts):
                continue
            if p.is_file() and p.relative_to(root) not in orig_files:
                p.unlink()
        for rel, data in orig_files.items():
            target = root / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        if clear_py:
            clear_pycache(root)
        graph_path.write_text(raw_graph_text, encoding="utf-8")

    return reset


def check_config_fail_open_reason(summary: str, expected_substr: str) -> tuple[bool, str]:
    """Verify run-all was caused by a config/global-input rule, never unrecognized-file fallback."""
    if "unrecognized file changed:" in summary:
        return False, f"masked by unrecognized file fallback in summary: {summary.strip()}"
    if expected_substr not in summary:
        return False, f"missing expected reason {expected_substr!r} in summary: {summary.strip()}"
    return True, "ok"


def evaluate_select_case(
    *,
    expect_fail: bool,
    gt_rc: int,
    gt_failed: set[str],
    sel_rc: int,
    sel_failed: set[str],
    outputs: dict[str, str],
    expect_run_all: bool = False,
    min_skip_pct: float | None = None,
    must_catch_substr: set[str] | None = None,
    must_not_catch_substr: set[str] | None = None,
    extra_result: tuple[bool, str] = (True, ""),
) -> tuple[bool, float, str]:
    """Enforce non-vacuous ground-truth failures, repro, run-all, skip-pct, and custom checks."""
    skip_pct = float(outputs.get("skip-pct") or 0.0)
    if expect_fail and (gt_rc == 0 or not gt_failed):
        return False, skip_pct, f"VACUOUS: expected GT failure with non-empty failed set, got rc={gt_rc} failed={sorted(gt_failed)}"
    if not expect_fail and gt_rc != 0:
        return False, skip_pct, f"UNEXPECTED GT FAILURE: rc={gt_rc} failed={sorted(gt_failed)}"

    run_all_out = outputs.get("run-all") == "true"
    missed = sorted(gt_failed - sel_failed) if expect_fail else []
    repro_ok = (sel_rc != 0 and not missed) if expect_fail else (sel_rc == 0)
    run_all_ok = run_all_out == expect_run_all
    prec_ok = min_skip_pct is None or skip_pct >= min_skip_pct
    catch_ok = True
    if must_catch_substr:
        for sub in must_catch_substr:
            if not any(sub in tid for tid in sel_failed):
                catch_ok = False
    not_catch_ok = True
    if must_not_catch_substr:
        for sub in must_not_catch_substr:
            if any(sub in tid for tid in sel_failed):
                not_catch_ok = False
    extra_ok, extra_detail = extra_result
    ok = repro_ok and run_all_ok and prec_ok and catch_ok and not_catch_ok and extra_ok
    detail = (
        f"gt_rc={gt_rc} gt_failed={sorted(gt_failed)} sel_rc={sel_rc} sel_failed={sorted(sel_failed)} "
        f"missed={missed} out={outputs} extra={extra_detail}"
    )
    return ok, skip_pct, "" if ok else detail


def _self_test() -> int:
    # 1. Non-empty ground-truth failure guard rejects rc!=0 with empty failed set
    ok_vac, _, msg_vac = evaluate_select_case(
        expect_fail=True,
        gt_rc=1,
        gt_failed=set(),
        sel_rc=1,
        sel_failed=set(),
        outputs={"run-all": "false", "skip-pct": "0.0"},
    )
    assert not ok_vac and "VACUOUS" in msg_vac, f"Expected vacuous guard rejection, got {ok_vac} {msg_vac}"

    # 2. Config fail-open reason guard rejects unrecognized-file fallback
    ok_mask, msg_mask = check_config_fail_open_reason(
        "Fail-open reason: `unrecognized file changed: tailwind.config.js`",
        "config or env file changed: tailwind.config.js",
    )
    assert not ok_mask and "unrecognized file" in msg_mask, f"Expected mask rejection, got {ok_mask} {msg_mask}"
    ok_real, _ = check_config_fail_open_reason(
        "Fail-open reason: `config or env file changed: tailwind.config.js`",
        "config or env file changed: tailwind.config.js",
    )
    assert ok_real

    # 3. decode_graph_tests decodes stringTable indices
    dec = decode_graph_tests(
        {
            "stringTable": ["a.ts", "a.ts::fn", "cfg.json"],
            "tests": [
                {
                    "id": "t.spec.ts::x",
                    "file": "t.spec.ts",
                    "name": "x",
                    "modules": [0],
                    "functions": [1],
                    "assets": [2],
                    "unskippable": False,
                }
            ],
        }
    )
    assert dec["t.spec.ts::x"]["modules"] == {"a.ts"}
    assert dec["t.spec.ts::x"]["functions"] == {"a.ts::fn"}
    assert dec["t.spec.ts::x"]["assets"] == {"cfg.json"}

    # 4. clean_base_env strips secret-like keys
    old = os.environ.get("API_SECRET_TOKEN")
    os.environ["API_SECRET_TOKEN"] = "never-leak-this"
    try:
        cleaned = clean_base_env()
        assert "API_SECRET_TOKEN" not in cleaned
    finally:
        if old is None:
            os.environ.pop("API_SECRET_TOKEN", None)
        else:
            os.environ["API_SECRET_TOKEN"] = old

    # 5. Shift-left guard: prevent duplicated harness helpers or inline gt_f <= sel_f checks
    gauntlet_dir = Path(__file__).resolve().parent
    for fname in ("cases_py_e2e.py", "cases_ts_e2e.py"):
        src = (gauntlet_dir / fname).read_text(encoding="utf-8")
        for forbidden in ("def _decode_graph_tests(", "def _real_node_bin("):
            assert forbidden not in src, f"{fname} re-introduced duplicated helper {forbidden!r}"
    ts_src = (gauntlet_dir / "cases_ts_e2e.py").read_text(encoding="utf-8")
    assert "_f <= sel_" not in ts_src and "gt_failed <= sel_" not in ts_src, (
        "cases_ts_e2e.py must route failure subset checks through sub_check_select/evaluate_select_case"
    )

    print("gauntlet_common self-test passed (5/5 invariants).")
    return 0


if __name__ == "__main__":
    if "--self-test" in sys.argv:
        raise SystemExit(_self_test())
    raise SystemExit("Usage: python3 benchmarks/gauntlet/gauntlet_common.py --self-test")
