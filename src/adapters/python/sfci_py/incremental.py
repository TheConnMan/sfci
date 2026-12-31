"""
Merge an incremental pytest recording into the graph cached from an earlier commit.

Selection has already proven that every input of an unselected test is unchanged, so its
recorded edges still hold and only the per-file AST hashes need refreshing. Records of selected
tests are always dropped, even when the new run produced no replacement, so a test that did
not record is treated as new next time instead of being trusted on stale edges.

A full recording also ties each test to earlier tests that mutated module state it reads. When only
one side of such a pair is re-recorded that link is never observed, so it is rebuilt here from the
`mutates` entry each mutating test carries.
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


def _scrubbed_ids(ids: list[str]) -> list[str]:
    """Return ids as the graph stores them, where secret-bearing parameters are redacted."""
    probes = [{"id": i, "name": "", "unskippable": False} for i in ids]
    scrub_secret_values_in_graph({"tests": probes})
    return [str(p["id"]) for p in probes]


def _touched_modules(record: dict) -> set[str]:
    return set(record["modules"]) | {fn.rsplit("::", 1)[0] for fn in record["functions"]}


def _inherit_mutator_state(tests: list[dict], fresh_ids: set[str], order: dict[str, int]) -> None:
    """Give every test the edges of earlier tests that mutate a module it touches.

    Pairs where both sides were kept already carry the link from the run that recorded them.
    """
    mutators: dict[str, list[dict]] = {}
    for t in tests:
        for mod in t["mutates"]["modules"] if "mutates" in t else ():
            mutators.setdefault(mod, []).append(t)
    # Resolved up front so an inherited module never pulls in further mutators
    inherited: list[tuple[dict, list[dict]]] = []
    for t in tests:
        position = order.get(t["id"], len(order))
        upstream = {
            m["id"]: m["mutates"]
            for mod in _touched_modules(t)
            for m in mutators.get(mod, ())
            if m is not t
            and (t["id"] in fresh_ids or m["id"] in fresh_ids)
            and order.get(m["id"], -1) <= position
        }
        inherited.append((t, list(upstream.values())))
    for t, sources in inherited:
        for src in sources:
            functions = [fn for fn in src["functions"] if fn.rsplit("::", 1)[0] != t["file"]]
            t["functions"] = sorted({*t["functions"], *functions})
            t["modules"] = sorted({*t["modules"], *(fn.rsplit("::", 1)[0] for fn in functions)})
            for field in ("assets", "envKeys", "dirReads"):
                t[field] = sorted({*t[field], *src[field]})
            t["unskippable"] = t["unskippable"] or src["unskippable"]


def merge_incremental(
    prior: dict,
    subset: dict | None,
    discovered_ids: list[str],
    selected_ids: list[str],
    git_root: Path,
) -> dict:
    """Return prior with deleted tests pruned, selected tests replaced, and hashes refreshed."""
    fresh: dict[str, Any] = subset or {}
    discovered = _scrubbed_ids(discovered_ids)
    keep_ids = set(discovered) - set(_scrubbed_ids(selected_ids))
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

    # Taken before inheritance: an input that only a re-recorded test verified needs its fresh digest
    kept_assets = refs(kept, "assets") | {m for m in refs(kept, "modules") if not m.endswith(".py")}
    kept_env, kept_dirs = refs(kept, "envKeys"), refs(kept, "dirReads")
    fresh_ids = {t["id"] for t in fresh.get("tests", [])}
    _inherit_mutator_state(tests, fresh_ids, {tid: pos for pos, tid in enumerate(discovered)})
    modules = refs(tests, "modules") | {fn.rsplit("::", 1)[0] for fn in refs(tests, "functions")}
    file_hashes: dict[str, Any] = {}
    for rel in sorted(m for m in modules if m.endswith(".py")):
        try:
            file_hashes[rel] = hash_python_source((git_root / rel).read_text(encoding="utf-8"), rel)
        except (OSError, SyntaxError, UnicodeDecodeError):
            # A test still referencing this file then fails graph validation, which fails open
            continue

    # Kept tests carry env keys only when selection verified their digests against the active
    # HMAC key, so prior and fresh digests always share one key.
    env_snapshot = carry("envSnapshot", kept_env)
    asset_hashes = carry("assetHashes", kept_assets)
    kept_test_files = {t["file"] for t in kept}
    test_file_hashes = carry("testFileHashes", kept_test_files)
    prior_bodies = prior.get("testFileBodies") if isinstance(prior.get("testFileBodies"), dict) else {}
    fresh_bodies = fresh.get("testFileBodies") if isinstance(fresh.get("testFileBodies"), dict) else {}
    merged_bodies = {
        **fresh_bodies,
        **{k: prior_bodies[k] for k in sorted(kept_test_files) if k in prior_bodies and k not in fresh_bodies},
    }
    merged_graph: dict[str, Any] = {
        **prior,
        "baseCommit": get_git_head(git_root),
        "hmacKeyFingerprint": (
            (fresh.get("hmacKeyFingerprint") or prior["hmacKeyFingerprint"]) if env_snapshot else ""
        ),
        # Selection fell back to a full run unless every prior global still matched
        "globalHashes": {**prior["globalHashes"], **fresh.get("globalHashes", {})},
        "envSnapshot": env_snapshot,
        "fileHashes": file_hashes,
        "assetHashes": asset_hashes,
        "dirHashes": carry("dirHashes", kept_dirs),
        "testFileHashes": test_file_hashes,
        **({"testFileBodies": merged_bodies} if merged_bodies else {}),
        "tests": tests,
    }
    if "observedRepoPaths" in prior and (subset is None or "observedRepoPaths" in fresh):
        # Never prune observedRepoPaths: keeping the full union guarantees a path dropped by
        # one re-recorded test remains observed for any other kept test that touched it.
        merged_graph["observedRepoPaths"] = sorted(
            set(prior.get("observedRepoPaths", [])) | set(fresh.get("observedRepoPaths", []))
        )
    else:
        merged_graph.pop("observedRepoPaths", None)
    return merged_graph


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
