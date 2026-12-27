"""
Merge an incremental pytest recording into the graph cached from an earlier commit.

Selection has already proven that every input of an unselected test is unchanged, so its
recorded edges still hold and only the per-file AST hashes need refreshing. Records of selected
tests are always dropped, even when the new run produced no replacement, so a test that did
not record is treated as new next time instead of being trusted on stale edges.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

from .hasher import hash_python_source
from .runner import (
    decode_graph_string_table,
    get_git_head,
    safe_write_graph_json,
    scrub_secret_values_in_graph,
)


def _load_graph(path: Path) -> dict:
    return decode_graph_string_table(json.loads(path.read_text(encoding="utf-8")))


def _scrubbed_ids(ids: list[str]) -> set[str]:
    """Return ids as the graph stores them, where secret-bearing parameters are redacted."""
    probes = [{"id": i, "name": "", "unskippable": False} for i in ids]
    scrub_secret_values_in_graph({"tests": probes})
    return {str(p["id"]) for p in probes}


def merge_incremental(
    prior: dict,
    subset: dict | None,
    discovered_ids: list[str],
    selected_ids: list[str],
    git_root: Path,
) -> dict:
    """Return prior with deleted tests pruned, selected tests replaced, and hashes refreshed."""
    fresh: dict[str, Any] = subset or {}
    keep_ids = _scrubbed_ids(discovered_ids) - _scrubbed_ids(selected_ids)
    kept = [t for t in prior["tests"] if t["id"] in keep_ids]
    tests = sorted(kept + fresh.get("tests", []), key=lambda t: str(t["id"]))

    def refs(records: list[dict], field: str) -> set[str]:
        return {ref for t in records for ref in t[field]}

    def carry(section: str, kept_refs: set[str]) -> dict[str, str]:
        """Fresh digests, except that inputs of kept tests stay at the state selection verified.

        Re-reading them here would bless a file the subset run itself just modified.
        """
        old = prior[section]
        return {**fresh.get(section, {}), **{k: old[k] for k in sorted(kept_refs) if k in old}}

    modules = refs(tests, "modules") | {fn.rsplit("::", 1)[0] for fn in refs(tests, "functions")}
    kept_assets = refs(kept, "assets") | {m for m in refs(kept, "modules") if not m.endswith(".py")}
    file_hashes: dict[str, Any] = {}
    for rel in sorted(m for m in modules if m.endswith(".py")):
        try:
            file_hashes[rel] = hash_python_source((git_root / rel).read_text(encoding="utf-8"), rel)
        except (OSError, SyntaxError, UnicodeDecodeError):
            # A test still referencing this file then fails graph validation, which fails open
            continue

    # Kept tests carry env keys only when selection verified their digests against the active
    # HMAC key, so prior and fresh digests always share one key.
    env_snapshot = carry("envSnapshot", refs(kept, "envKeys"))
    return {
        **prior,
        "baseCommit": get_git_head(git_root),
        "hmacKeyFingerprint": (
            (fresh.get("hmacKeyFingerprint") or prior["hmacKeyFingerprint"]) if env_snapshot else ""
        ),
        # Selection fell back to a full run unless every prior global still matched
        "globalHashes": {**prior["globalHashes"], **fresh.get("globalHashes", {})},
        "envSnapshot": env_snapshot,
        "fileHashes": file_hashes,
        "assetHashes": carry("assetHashes", kept_assets),
        "dirHashes": carry("dirHashes", refs(kept, "dirReads")),
        "testFileHashes": carry("testFileHashes", {t["file"] for t in kept}),
        "tests": tests,
    }


def main(plan_path: Path, git_root: Path) -> int:
    plan = json.loads(plan_path.read_text(encoding="utf-8"))
    subset_path = plan["subset"]
    merged = merge_incremental(
        _load_graph(Path(plan["prior"])),
        _load_graph(Path(subset_path)) if subset_path else None,
        plan["discovered"],
        plan["selected"],
        git_root.resolve(),
    )
    return 0 if safe_write_graph_json(Path(plan["out"]), merged) else 1


if __name__ == "__main__":
    raise SystemExit(main(Path(sys.argv[1]), Path(sys.argv[2])))
