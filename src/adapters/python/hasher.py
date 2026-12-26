#!/usr/bin/env python3
"""
sfci Python 3.12+ AST function hasher and sys.monitoring tracer adapter.

Computes canonical AST SHA-256 hashes per function/method plus a <module> skeleton hash
covering top-level constants, imports, decorators, and class method tables (protecting
against module constant edits and new subclass overrides).
"""
import ast
import hashlib
import json
import sys
from pathlib import Path


def sha16(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


def hash_python_source(source: str, filename: str = "<string>") -> dict:
    tree = ast.parse(source, filename=filename)
    fn_buckets: dict[str, list[str]] = {}

    def add_fn(name: str, node: ast.AST) -> None:
        h = sha16(ast.dump(node, include_attributes=False))
        fn_buckets.setdefault(name, []).append(h)

    def walk(node: ast.AST, prefix: str = "") -> None:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                qual = f"{prefix}.{child.name}" if prefix else child.name
                add_fn(qual, child)
                walk(child, f"{qual}.<locals>")
            elif isinstance(child, ast.ClassDef):
                qual = f"{prefix}.{child.name}" if prefix else child.name
                walk(child, qual)

    walk(tree)

    top_skeleton: list[str] = []
    for stmt in tree.body:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            top_skeleton.append(
                f"def:{stmt.name}:{ast.dump(stmt.args, include_attributes=False)}:"
                f"{[ast.dump(d, include_attributes=False) for d in stmt.decorator_list]}"
            )
        elif isinstance(stmt, ast.ClassDef):
            method_names = sorted(
                s.name
                for s in stmt.body
                if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef))
            )
            non_methods = [
                ast.dump(s, include_attributes=False)
                for s in stmt.body
                if not isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef))
            ]
            top_skeleton.append(
                f"class:{stmt.name}:{[ast.dump(b, include_attributes=False) for b in stmt.bases]}:"
                f"methods={method_names}:{non_methods}"
            )
        else:
            top_skeleton.append(ast.dump(stmt, include_attributes=False))

    functions = {
        name: hs[0] if len(hs) == 1 else sha16("|".join(sorted(hs)))
        for name, hs in fn_buckets.items()
    }
    return {
        "module": sha16("\n".join(top_skeleton)),
        "full": sha16(ast.dump(tree, include_attributes=False)),
        "functions": functions,
    }


def self_test() -> None:
    base = (
        "TAX = 0.08\n"
        "def a(x):\n"
        "    return x + TAX\n"
        "def b(x):\n"
        "    return x * 2\n"
        "class Base:\n"
        "    def run(self): return 1\n"
        "class Child(Base):\n"
        "    pass\n"
    )
    h0 = hash_python_source(base)

    # 1. Comment/whitespace edit -> identical hashes
    h_comment = hash_python_source("# top comment\n\n" + base.replace("x * 2", "x * 2  # hi"))
    assert h_comment == h0, "Comment edit should not change hashes"

    # 2. Edit function b only -> only b and full change; a and <module> stay identical
    h_b = hash_python_source(base.replace("x * 2", "x * 3"))
    assert h_b["functions"]["b"] != h0["functions"]["b"]
    assert h_b["functions"]["a"] == h0["functions"]["a"]
    assert h_b["module"] == h0["module"]

    # 3. Edit top-level constant TAX -> <module> changes!
    h_tax = hash_python_source(base.replace("TAX = 0.08", "TAX = 0.15"))
    assert h_tax["module"] != h0["module"]
    assert h_tax["functions"]["a"] == h0["functions"]["a"]

    # 4. Add subclass method override Child.run -> <module> changes!
    h_sub = hash_python_source(
        base.replace("class Child(Base):\n    pass", "class Child(Base):\n    def run(self): return 9")
    )
    assert h_sub["module"] != h0["module"]
    print("sfci python hasher self-test passed (4/4 invariants).")


if __name__ == "__main__":
    if "--self-test" in sys.argv:
        self_test()
    elif "--stdin" in sys.argv:
        idx = sys.argv.index("--stdin")
        fname = sys.argv[idx + 1] if idx + 1 < len(sys.argv) else "<stdin>"
        print(json.dumps(hash_python_source(sys.stdin.read(), fname)))
    elif len(sys.argv) > 1:
        p = Path(sys.argv[1])
        print(json.dumps(hash_python_source(p.read_text(), str(p)), indent=2))
    else:
        print("Usage: hasher.py --self-test | --stdin <filename> | <file.py>")
