#!/usr/bin/env python3
"""
sfci Python 3.12+ AST function hasher.

Computes canonical AST SHA-256 hashes per function/method plus a <module> skeleton hash
covering top-level constants, imports, decorators, class keywords/metaclasses, ordered
method headers (name, async, args, return annotations, decorators), and function return
annotations. Preserves duplicate-definition order and recurses into compound statements.
"""
from __future__ import annotations

import ast
import hashlib
import json
import sys
from pathlib import Path


def sha16(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


def _dump(node: ast.AST | None) -> str:
    if node is None:
        return "None"
    return ast.dump(node, include_attributes=False)


def _fn_header(stmt: ast.FunctionDef | ast.AsyncFunctionDef) -> str:
    kind = "async_def" if isinstance(stmt, ast.AsyncFunctionDef) else "def"
    decs = [_dump(d) for d in stmt.decorator_list]
    return f"{kind}:{stmt.name}:args={_dump(stmt.args)}:ret={_dump(stmt.returns)}:decs={decs}"


def _class_skeleton(stmt: ast.ClassDef) -> str:
    bases = [_dump(b) for b in stmt.bases]
    keywords = [_dump(kw) for kw in stmt.keywords]
    decs = [_dump(d) for d in stmt.decorator_list]
    body_parts: list[str] = []
    for member in stmt.body:
        if isinstance(member, (ast.FunctionDef, ast.AsyncFunctionDef)):
            body_parts.append(_fn_header(member))
        elif isinstance(member, ast.ClassDef):
            body_parts.append(_class_skeleton(member))
        else:
            body_parts.append(_dump(member))
    return f"class:{stmt.name}:decs={decs}:bases={bases}:kw={keywords}:body={body_parts}"


def hash_python_source(source: str, filename: str = "<string>") -> dict:
    tree = ast.parse(source, filename=filename)
    fn_buckets: dict[str, list[str]] = {}

    def add_fn(name: str, node: ast.AST) -> None:
        h = sha16(_dump(node))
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
            else:
                # Recurse into compound blocks (if, try, with, for, while, match, etc.)
                walk(child, prefix)

    walk(tree)

    top_skeleton: list[str] = []
    for stmt in tree.body:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            top_skeleton.append(_fn_header(stmt))
        elif isinstance(stmt, ast.ClassDef):
            top_skeleton.append(_class_skeleton(stmt))
        else:
            top_skeleton.append(_dump(stmt))

    # Preserve duplicate-definition order (do not sort duplicate buckets)
    functions = {
        name: hs[0] if len(hs) == 1 else sha16("|".join(hs))
        for name, hs in fn_buckets.items()
    }
    return {
        "module": sha16("\n".join(top_skeleton)),
        "full": sha16(_dump(tree)),
        "functions": functions,
    }


def self_test() -> None:
    base = (
        "TAX = 0.08\n"
        "def a(x: int) -> float:\n"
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

    # 3. Edit top-level constant TAX -> <module> changes
    h_tax = hash_python_source(base.replace("TAX = 0.08", "TAX = 0.15"))
    assert h_tax["module"] != h0["module"]
    assert h_tax["functions"]["a"] == h0["functions"]["a"]

    # 4. Add subclass method override Child.run -> <module> changes
    h_sub = hash_python_source(
        base.replace("class Child(Base):\n    pass", "class Child(Base):\n    def run(self): return 9")
    )
    assert h_sub["module"] != h0["module"]

    # 5. Class decorator edit (@dataclass(frozen=False) -> frozen=True) -> <module> changes
    dc_a = "from dataclasses import dataclass\n@dataclass(frozen=False)\nclass Item:\n    x: int\n"
    dc_b = "from dataclasses import dataclass\n@dataclass(frozen=True)\nclass Item:\n    x: int\n"
    assert hash_python_source(dc_a)["module"] != hash_python_source(dc_b)["module"]

    # 6. Class keyword (metaclass) edit -> <module> changes
    mc_a = "class M1(type): pass\nclass M2(type): pass\nclass C(metaclass=M1):\n    pass\n"
    mc_b = "class M1(type): pass\nclass M2(type): pass\nclass C(metaclass=M2):\n    pass\n"
    assert hash_python_source(mc_a)["module"] != hash_python_source(mc_b)["module"]

    # 7. Method decorator (@property) edit -> <module> changes
    prop_a = "class Box:\n    def val(self): return 1\n"
    prop_b = "class Box:\n    @property\n    def val(self): return 1\n"
    assert hash_python_source(prop_a)["module"] != hash_python_source(prop_b)["module"]

    # 8. Function return annotation edit -> <module> changes
    ret_a = "def api(x: int) -> int:\n    return x\n"
    ret_b = "def api(x: int) -> str:\n    return x\n"
    assert hash_python_source(ret_a)["module"] != hash_python_source(ret_b)["module"]

    # 9. Duplicate definition reorder -> function hash changes (order preserved)
    dup_a = "def f():\n    return 1\ndef f():\n    return 2\n"
    dup_b = "def f():\n    return 2\ndef f():\n    return 1\n"
    assert hash_python_source(dup_a)["functions"]["f"] != hash_python_source(dup_b)["functions"]["f"]

    # 10. Compound block recursion (def inside if/try/with/match)
    cond = "FLAG = True\nif FLAG:\n    def guarded():\n        return 1\n"
    h_cond = hash_python_source(cond)
    assert "guarded" in h_cond["functions"]
    assert hash_python_source(cond.replace("return 1", "return 2"))["functions"]["guarded"] != h_cond["functions"]["guarded"]

    print("sfci python hasher self-test passed (10/10 invariants).")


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
