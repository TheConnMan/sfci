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
    tparams = [_dump(tp) for tp in getattr(stmt, "type_params", ())]
    doc = ast.get_docstring(stmt, clean=False)
    return (
        f"{kind}:{stmt.name}:tparams={tparams}:args={_dump(stmt.args)}"
        f":ret={_dump(stmt.returns)}:decs={decs}:doc={doc!r}"
    )


def _class_skeleton(stmt: ast.ClassDef) -> str:
    bases = [_dump(b) for b in stmt.bases]
    keywords = [_dump(kw) for kw in stmt.keywords]
    decs = [_dump(d) for d in stmt.decorator_list]
    tparams = [_dump(tp) for tp in getattr(stmt, "type_params", ())]
    doc = ast.get_docstring(stmt, clean=False)
    body_parts: list[str] = []
    for member in stmt.body:
        if isinstance(member, (ast.FunctionDef, ast.AsyncFunctionDef)):
            body_parts.append(_fn_header(member))
        elif isinstance(member, ast.ClassDef):
            body_parts.append(_class_skeleton(member))
        else:
            body_parts.append(_dump(member))
    return (
        f"class:{stmt.name}:tparams={tparams}:decs={decs}"
        f":bases={bases}:kw={keywords}:doc={doc!r}:body={body_parts}"
    )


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

    functions = {
        name: hs[0] if len(hs) == 1 else sha16("|".join(hs))
        for name, hs in fn_buckets.items()
    }
    return {
        "module": sha16("\n".join(top_skeleton)),
        "full": sha16(_dump(tree)),
        "functions": functions,
        "stateless": _is_python_module_stateless(tree),
    }


_PURE_PY_STDLIB_MODULES = frozenset(
    {
        "__future__",
        "math",
        "typing",
        "typing_extensions",
        "fractions",
        "string",
        "itertools",
        "operator",
        "numbers",
        "dataclasses",
    }
)

_ALLOWED_TEST_STDLIB_MODULES = frozenset({"__future__", "math", "typing", "dataclasses"})

_ALLOWED_PYTEST_ATTRS = frozenset(
    {"fixture", "mark", "param", "raises", "approx", "fail", "skip", "xfail"}
)

_UNSAFE_STATELESS_CALLS = frozenset(
    {
        "setattr",
        "delattr",
        "getattr",
        "globals",
        "locals",
        "vars",
        "exec",
        "eval",
        "__import__",
        "open",
        "input",
        "compile",
        "breakpoint",
    }
)

_PY_MUTATING_METHODS = frozenset(
    {
        "append",
        "extend",
        "insert",
        "pop",
        "remove",
        "clear",
        "sort",
        "reverse",
        "update",
        "setdefault",
        "popitem",
        "add",
        "discard",
        "intersection_update",
        "difference_update",
        "symmetric_difference_update",
        "write",
        "writelines",
        "truncate",
        "flush",
        "close",
        "seek",
        "put",
        "set",
        "delete",
        "seed",
        "setstate",
        "setenv",
        "delenv",
        "setattr",
        "delattr",
        "setitem",
        "delitem",
        "chdir",
        "syspath_prepend",
    }
)

_PY_PURE_READONLY_METHODS = frozenset(
    {
        "lower",
        "upper",
        "title",
        "capitalize",
        "casefold",
        "swapcase",
        "strip",
        "lstrip",
        "rstrip",
        "removeprefix",
        "removesuffix",
        "split",
        "rsplit",
        "splitlines",
        "partition",
        "rpartition",
        "join",
        "replace",
        "startswith",
        "endswith",
        "find",
        "rfind",
        "index",
        "rindex",
        "count",
        "format",
        "encode",
        "decode",
        "isdigit",
        "isalpha",
        "isalnum",
        "isspace",
        "islower",
        "isupper",
        "isnumeric",
        "isdecimal",
        "isascii",
        "keys",
        "values",
        "items",
        "get",
        "copy",
        "union",
        "intersection",
        "difference",
        "symmetric_difference",
        "issubset",
        "issuperset",
        "isdisjoint",
        "bit_length",
        "bit_count",
        "is_integer",
        "as_integer_ratio",
        "real",
        "imag",
        "conjugate",
    }
)

_EXCLUDED_REPO_DIR_PARTS = frozenset(
    {".venv", "venv", "site-packages", "node_modules", ".git", ".sfci", "__pycache__"}
)


def _is_immutable_py_expr(node: ast.AST | None) -> bool:
    if node is None:
        return False
    if isinstance(node, ast.Constant):
        return isinstance(node.value, (str, int, float, bool, bytes, type(None)))
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.UAdd, ast.USub, ast.Not, ast.Invert)):
        return _is_immutable_py_expr(node.operand)
    if isinstance(node, ast.Tuple):
        return all(_is_immutable_py_expr(e) for e in node.elts)
    return False


def _is_fresh_py_container(node: ast.AST | None) -> bool:
    """True only for freshly allocated literal containers containing no refs to non-local values."""
    if node is None:
        return False
    if isinstance(node, ast.List):
        return all(_is_immutable_py_expr(e) or _is_fresh_py_container(e) for e in node.elts)
    if isinstance(node, ast.Set):
        return all(_is_immutable_py_expr(e) or _is_fresh_py_container(e) for e in node.elts)
    if isinstance(node, ast.Dict):
        return all(
            k is not None
            and _is_immutable_py_expr(k)
            and (_is_immutable_py_expr(v) or _is_fresh_py_container(v))
            for k, v in zip(node.keys, node.values)
        )
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id in ("list", "dict", "set")
        and not node.args
        and not node.keywords
    ):
        return True
    return False


def _has_unsafe_fn_defaults(args: ast.arguments) -> bool:
    for d in args.defaults:
        if not _is_immutable_py_expr(d):
            return True
    for d in args.kw_defaults:
        if d is not None and not _is_immutable_py_expr(d):
            return True
    return False


def _collect_store_names(target: ast.AST, out: set[str]) -> None:
    for sub in ast.walk(target):
        if isinstance(sub, ast.Name) and isinstance(sub.ctx, ast.Store):
            out.add(sub.id)


def _collect_fresh_and_scalar_locals_py(
    fn: ast.FunctionDef | ast.AsyncFunctionDef,
) -> tuple[set[str], set[str]]:
    """Return (fresh_mutable_locals, pure_scalar_locals) inside `fn` (fail-closed)."""
    disqualified_fresh: set[str] = set()
    disqualified_scalar: set[str] = set()
    fresh_candidates: set[str] = set()
    scalar_candidates: set[str] = set()

    all_args = [*fn.args.posonlyargs, *fn.args.args, *fn.args.kwonlyargs]
    if fn.args.vararg is not None:
        all_args.append(fn.args.vararg)
    if fn.args.kwarg is not None:
        all_args.append(fn.args.kwarg)
    for a in all_args:
        disqualified_fresh.add(a.arg)
        disqualified_scalar.add(a.arg)

    for sub in ast.walk(fn):
        if sub is fn:
            continue
        if isinstance(sub, ast.Assign):
            if len(sub.targets) == 1 and isinstance(sub.targets[0], ast.Name):
                nm = sub.targets[0].id
                if _is_fresh_py_container(sub.value):
                    fresh_candidates.add(nm)
                    disqualified_scalar.add(nm)
                elif _is_immutable_py_expr(sub.value):
                    scalar_candidates.add(nm)
                    disqualified_fresh.add(nm)
                else:
                    disqualified_fresh.add(nm)
                    disqualified_scalar.add(nm)
            else:
                for t in sub.targets:
                    _collect_store_names(t, disqualified_fresh)
                    _collect_store_names(t, disqualified_scalar)
        elif isinstance(sub, ast.AnnAssign):
            if isinstance(sub.target, ast.Name):
                nm = sub.target.id
                if sub.value is not None and _is_fresh_py_container(sub.value):
                    fresh_candidates.add(nm)
                    disqualified_scalar.add(nm)
                elif sub.value is not None and _is_immutable_py_expr(sub.value):
                    scalar_candidates.add(nm)
                    disqualified_fresh.add(nm)
                else:
                    disqualified_fresh.add(nm)
                    disqualified_scalar.add(nm)
            else:
                _collect_store_names(sub.target, disqualified_fresh)
                _collect_store_names(sub.target, disqualified_scalar)
        elif isinstance(sub, ast.AugAssign):
            if isinstance(sub.target, ast.Name):
                if not _is_fresh_py_container(sub.value):
                    disqualified_fresh.add(sub.target.id)
        elif isinstance(sub, (ast.For, ast.AsyncFor)):
            _collect_store_names(sub.target, disqualified_fresh)
            _collect_store_names(sub.target, disqualified_scalar)
        elif isinstance(sub, (ast.With, ast.AsyncWith)):
            for item in sub.items:
                if item.optional_vars is not None:
                    _collect_store_names(item.optional_vars, disqualified_fresh)
                    _collect_store_names(item.optional_vars, disqualified_scalar)
        elif isinstance(sub, ast.comprehension):
            _collect_store_names(sub.target, disqualified_fresh)
            _collect_store_names(sub.target, disqualified_scalar)
        elif isinstance(sub, ast.ExceptHandler) and sub.name:
            disqualified_fresh.add(sub.name)
            disqualified_scalar.add(sub.name)
        elif isinstance(sub, ast.NamedExpr) and isinstance(sub.target, ast.Name):
            disqualified_fresh.add(sub.target.id)
            disqualified_scalar.add(sub.target.id)
        elif isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            disqualified_fresh.add(sub.name)
            disqualified_scalar.add(sub.name)
        elif isinstance(sub, (ast.Import, ast.ImportFrom)):
            for alias in sub.names:
                bound = alias.asname or alias.name.split(".")[0]
                disqualified_fresh.add(bound)
                disqualified_scalar.add(bound)
        elif isinstance(sub, ast.Delete):
            for t in sub.targets:
                if isinstance(t, ast.Name):
                    disqualified_fresh.add(t.id)
                    disqualified_scalar.add(t.id)

    return fresh_candidates - disqualified_fresh, scalar_candidates - disqualified_scalar


def _py_fn_is_stateless(
    fn: ast.FunctionDef | ast.AsyncFunctionDef,
    imported_pure_mods: frozenset[str],
) -> bool:
    if fn.decorator_list:
        return False
    if _has_unsafe_fn_defaults(fn.args):
        return False

    fresh_locals, scalar_locals = _collect_fresh_and_scalar_locals_py(fn)

    def check_node(node: ast.AST, cur_fresh: set[str], cur_scalar: set[str]) -> bool:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            return _py_fn_is_stateless(node, imported_pure_mods)
        if isinstance(node, ast.Lambda):
            if _has_unsafe_fn_defaults(node.args):
                return False
            # Lambda parameters are never fresh mutable locals; disallow mutating outer fresh locals too
            return check_node(node.body, set(), cur_scalar)
        if isinstance(
            node,
            (ast.Global, ast.Nonlocal, ast.Import, ast.ImportFrom, ast.ClassDef, ast.With, ast.AsyncWith),
        ):
            return False
        if isinstance(node, ast.Name) and node.id in _UNSAFE_STATELESS_CALLS:
            return False
        if isinstance(node, ast.Attribute):
            if node.attr in _UNSAFE_STATELESS_CALLS:
                return False
            if node.attr.startswith("__") and node.attr.endswith("__"):
                return False
            if isinstance(node.ctx, (ast.Store, ast.Del)):
                return False
        if isinstance(node, ast.Subscript) and isinstance(node.ctx, (ast.Store, ast.Del)):
            if not (isinstance(node.value, ast.Name) and node.value.id in cur_fresh):
                return False
        if isinstance(node, ast.AugAssign):
            if isinstance(node.target, ast.Attribute):
                return False
            if isinstance(node.target, ast.Subscript):
                if not (
                    isinstance(node.target.value, ast.Name)
                    and node.target.value.id in cur_fresh
                ):
                    return False
            elif isinstance(node.target, ast.Name):
                if node.target.id not in cur_fresh and node.target.id not in cur_scalar:
                    return False
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id in _UNSAFE_STATELESS_CALLS:
                return False
            if isinstance(node.func, ast.Attribute):
                attr = node.func.attr
                if attr in _UNSAFE_STATELESS_CALLS or (attr.startswith("__") and attr.endswith("__")):
                    return False
                recv = node.func.value
                if attr in _PY_MUTATING_METHODS:
                    if not (isinstance(recv, ast.Name) and recv.id in cur_fresh):
                        return False
                elif isinstance(recv, ast.Name) and (
                    recv.id in cur_fresh or recv.id in imported_pure_mods
                ):
                    pass
                elif attr in _PY_PURE_READONLY_METHODS:
                    pass
                else:
                    return False
        for child in ast.iter_child_nodes(node):
            if not check_node(child, cur_fresh, cur_scalar):
                return False
        return True

    for stmt in fn.body:
        if not check_node(stmt, fresh_locals, scalar_locals):
            return False
    return True


def _is_python_module_stateless(tree: ast.Module) -> bool:
    """Fail-closed static check proving a Python module cannot retain or mutate shared state."""
    imported_pure_mods: set[str] = set()
    for stmt in tree.body:
        if isinstance(stmt, ast.Pass):
            continue
        if (
            isinstance(stmt, ast.Expr)
            and isinstance(stmt.value, ast.Constant)
            and isinstance(stmt.value.value, str)
        ):
            continue
        if isinstance(stmt, ast.Import):
            for alias in stmt.names:
                root_mod = alias.name.split(".")[0]
                if root_mod not in _PURE_PY_STDLIB_MODULES:
                    return False
                imported_pure_mods.add(alias.asname or root_mod)
            continue
        if isinstance(stmt, ast.ImportFrom):
            if stmt.level != 0 or not stmt.module:
                return False
            root_mod = stmt.module.split(".")[0]
            if root_mod not in _PURE_PY_STDLIB_MODULES:
                return False
            continue
        if isinstance(stmt, ast.Assign):
            if not all(isinstance(t, ast.Name) for t in stmt.targets):
                return False
            if not _is_immutable_py_expr(stmt.value):
                return False
            continue
        if isinstance(stmt, ast.AnnAssign):
            if not isinstance(stmt.target, ast.Name):
                return False
            if stmt.value is not None and not _is_immutable_py_expr(stmt.value):
                return False
            continue
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if not _py_fn_is_stateless(stmt, frozenset(imported_pure_mods)):
                return False
            continue
        return False
    return True


def _has_fixture_decorator(node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    for dec in node.decorator_list:
        for sub in ast.walk(dec):
            if isinstance(sub, ast.Name) and "fixture" in sub.id.lower():
                return True
            if isinstance(sub, ast.Attribute) and "fixture" in sub.attr.lower():
                return True
    return False


def _fn_uses_global_or_nonlocal(node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    for sub in ast.walk(node):
        if isinstance(sub, (ast.Global, ast.Nonlocal)):
            return True
    return False


def _collect_external_name_refs(tree: ast.Module) -> dict[str, int]:
    """Count every Name load, Attribute name, and function parameter name across the AST."""
    counts: dict[str, int] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
            counts[node.id] = counts.get(node.id, 0) + 1
        elif isinstance(node, ast.Attribute):
            counts[node.attr] = counts.get(node.attr, 0) + 1
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            all_args = [
                *node.args.posonlyargs,
                *node.args.args,
                *node.args.kwonlyargs,
            ]
            if node.args.vararg is not None:
                all_args.append(node.args.vararg)
            if node.args.kwarg is not None:
                all_args.append(node.args.kwarg)
            for arg in all_args:
                counts[arg.arg] = counts.get(arg.arg, 0) + 1
    return counts


def _collect_own_refs(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> dict[str, int]:
    counts: dict[str, int] = {}
    for node in ast.walk(fn):
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
            counts[node.id] = counts.get(node.id, 0) + 1
        elif isinstance(node, ast.Attribute):
            counts[node.attr] = counts.get(node.attr, 0) + 1
    return counts


_UNSAFE_PY_BUILTINS = frozenset(
    {"setattr", "delattr", "globals", "vars", "exec", "eval", "__import__"}
)


def _collect_local_names(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> set[str]:
    """Collect parameter and locally assigned variable names inside a function body."""
    names: set[str] = set()
    all_args = [*fn.args.posonlyargs, *fn.args.args, *fn.args.kwonlyargs]
    if fn.args.vararg is not None:
        all_args.append(fn.args.vararg)
    if fn.args.kwarg is not None:
        all_args.append(fn.args.kwarg)
    for a in all_args:
        names.add(a.arg)
    for sub in ast.walk(fn):
        if isinstance(sub, ast.Name) and isinstance(sub.ctx, ast.Store):
            names.add(sub.id)
        elif isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and sub is not fn:
            names.add(sub.name)
        elif isinstance(sub, ast.ExceptHandler) and sub.name:
            names.add(sub.name)
        elif isinstance(sub, (ast.Import, ast.ImportFrom)):
            for alias in sub.names:
                names.add(alias.asname or alias.name.split(".")[0])
    return names


def _root_name(node: ast.AST) -> str | None:
    cur = node
    while isinstance(cur, (ast.Attribute, ast.Subscript)):
        cur = cur.value
    if isinstance(cur, ast.Name):
        return cur.id
    return None


def _resolve_git_root_hint(repo_root: Path | None, filename: str) -> Path | None:
    if repo_root is None:
        return None
    root = repo_root.resolve()
    if (root / filename).is_file() or (root / ".git").exists():
        return root
    cur = root
    while cur.parent != cur:
        if (cur / ".git").exists():
            return cur
        cur = cur.parent
    return root


def _is_valid_repo_py_file(path: Path, root: Path) -> bool:
    try:
        resolved = path.resolve()
        if not resolved.is_file() or not resolved.is_relative_to(root):
            return False
        rel_parts = resolved.relative_to(root).parts
        return not any(p in _EXCLUDED_REPO_DIR_PARTS for p in rel_parts)
    except OSError:
        return False


def _is_repo_python_module(
    mod_name: str | None,
    level: int,
    filename: str,
    repo_root: Path | None,
    imported_names: list[str] | None = None,
) -> bool:
    root = _resolve_git_root_hint(repo_root, filename)
    if root is None:
        return False

    if level > 0:
        try:
            file_dir = (root / filename).resolve().parent
            if not file_dir.is_relative_to(root):
                return False
            base = file_dir
            for _ in range(level - 1):
                base = base.parent
            if not base.is_relative_to(root):
                return False
        except OSError:
            return False
        if mod_name:
            target = base.joinpath(*mod_name.split("."))
            if _is_valid_repo_py_file(target.with_suffix(".py"), root) or _is_valid_repo_py_file(
                target / "__init__.py", root
            ):
                return True
            if imported_names and target.is_dir():
                return all(
                    n != "*"
                    and (
                        _is_valid_repo_py_file(target / f"{n}.py", root)
                        or _is_valid_repo_py_file(target / n / "__init__.py", root)
                    )
                    for n in imported_names
                )
            return False
        if not imported_names:
            return False
        return all(
            n != "*"
            and (
                _is_valid_repo_py_file(base / f"{n}.py", root)
                or _is_valid_repo_py_file(base / n / "__init__.py", root)
                or _is_valid_repo_py_file(base / "__init__.py", root)
            )
            for n in imported_names
        )

    if not mod_name:
        return False
    root_mod = mod_name.split(".")[0]
    if root_mod in sys.stdlib_module_names:
        return False

    parts = mod_name.split(".")
    search_roots: list[Path] = [root, root / "src"]
    try:
        file_dir = (root / filename).resolve().parent
        if file_dir.is_relative_to(root) and file_dir not in search_roots:
            search_roots.append(file_dir)
    except OSError:
        pass

    for sr in search_roots:
        target = sr.joinpath(*parts)
        if _is_valid_repo_py_file(target.with_suffix(".py"), root) or _is_valid_repo_py_file(
            target / "__init__.py", root
        ):
            return True
        if imported_names and target.is_dir():
            if all(
                n != "*"
                and (
                    _is_valid_repo_py_file(target / f"{n}.py", root)
                    or _is_valid_repo_py_file(target / n / "__init__.py", root)
                )
                for n in imported_names
            ):
                return True
    return False


def _file_has_unsafe_shared_state(
    tree: ast.Module,
    filename: str = "<string>",
    repo_root: Path | None = None,
) -> bool:
    """Return True if any construct or non-allowlisted import can mutate state across sibling tests."""
    pytest_aliases: set[str] = set()

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                mod = alias.name
                root_mod = mod.split(".")[0]
                if mod == "pytest":
                    pytest_aliases.add(alias.asname or "pytest")
                elif root_mod in _ALLOWED_TEST_STDLIB_MODULES:
                    continue
                elif _is_repo_python_module(mod, 0, filename, repo_root):
                    continue
                else:
                    return True
        elif isinstance(node, ast.ImportFrom):
            names = [a.name for a in node.names]
            if "*" in names:
                return True
            if node.level == 0 and node.module == "pytest":
                if not all(n in _ALLOWED_PYTEST_ATTRS for n in names):
                    return True
            elif (
                node.level == 0
                and node.module
                and node.module.split(".")[0] in _ALLOWED_TEST_STDLIB_MODULES
            ):
                continue
            elif _is_repo_python_module(node.module, node.level, filename, repo_root, names):
                continue
            else:
                return True
        elif isinstance(node, (ast.Global, ast.Nonlocal)):
            return True
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if _has_unsafe_fn_defaults(node.args):
                return True
        elif isinstance(node, ast.Lambda):
            if _has_unsafe_fn_defaults(node.args):
                return True
        elif isinstance(node, ast.Name):
            if node.id in _UNSAFE_PY_BUILTINS or node.id in ("monkeypatch", "MonkeyPatch"):
                return True
        elif isinstance(node, ast.Attribute):
            if node.attr in _UNSAFE_PY_BUILTINS or node.attr in ("monkeypatch", "MonkeyPatch"):
                return True
            if node.attr.startswith("__") and node.attr.endswith("__"):
                return True
            if isinstance(node.ctx, (ast.Store, ast.Del)):
                if not (isinstance(node.value, ast.Name) and node.value.id == "self"):
                    return True
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id in _UNSAFE_PY_BUILTINS:
                return True
            if isinstance(node.func, ast.Attribute) and node.func.attr in _UNSAFE_PY_BUILTINS:
                return True

    if pytest_aliases:
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Attribute)
                and isinstance(node.value, ast.Name)
                and node.value.id in pytest_aliases
                and node.attr not in _ALLOWED_PYTEST_ATTRS
            ):
                return True

    # Check every function/method body so subscript writes, in-place aug-assigns, and mutating
    # method calls are ONLY allowed on freshly allocated literal container locals.
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        fresh_locals, scalar_locals = _collect_fresh_and_scalar_locals_py(node)
        for sub in ast.walk(node):
            if isinstance(sub, ast.Subscript) and isinstance(sub.ctx, (ast.Store, ast.Del)):
                if not (isinstance(sub.value, ast.Name) and sub.value.id in fresh_locals):
                    return True
            elif isinstance(sub, ast.AugAssign):
                if isinstance(sub.target, ast.Subscript):
                    if not (
                        isinstance(sub.target.value, ast.Name)
                        and sub.target.value.id in fresh_locals
                    ):
                        return True
                elif isinstance(sub.target, ast.Name):
                    if (
                        sub.target.id not in fresh_locals
                        and sub.target.id not in scalar_locals
                    ):
                        return True
            elif isinstance(sub, ast.Call) and isinstance(sub.func, ast.Attribute):
                recv = sub.func.value
                attr = sub.func.attr
                if attr in _PY_MUTATING_METHODS:
                    if not (isinstance(recv, ast.Name) and recv.id in fresh_locals):
                        return True
                if isinstance(recv, (ast.Attribute, ast.Subscript)):
                    root = _root_name(recv)
                    if root is None or (root not in fresh_locals and root != "self"):
                        return True
    return False


def _fixture_decorator_scope(node: ast.FunctionDef | ast.AsyncFunctionDef) -> str | None:
    """Return None if not a fixture, 'function' if proven function-scoped, else 'unsafe'."""
    is_fix = False
    for dec in node.decorator_list:
        dec_is_fix = False
        for sub in ast.walk(dec):
            if isinstance(sub, ast.Name) and "fixture" in sub.id.lower():
                dec_is_fix = True
                break
            if isinstance(sub, ast.Attribute) and "fixture" in sub.attr.lower():
                dec_is_fix = True
                break
        if not dec_is_fix:
            continue
        is_fix = True
        if isinstance(dec, (ast.Name, ast.Attribute)):
            continue
        if isinstance(dec, ast.Call):
            if dec.args:
                if (
                    len(dec.args) == 1
                    and isinstance(dec.args[0], ast.Constant)
                    and dec.args[0].value == "function"
                ):
                    pass
                else:
                    return "unsafe"
            for kw in dec.keywords:
                if kw.arg is None:
                    return "unsafe"
                if kw.arg == "scope":
                    if not (isinstance(kw.value, ast.Constant) and kw.value.value == "function"):
                        return "unsafe"
                elif kw.arg == "autouse":
                    if not (isinstance(kw.value, ast.Constant) and kw.value.value is False):
                        return "unsafe"
        else:
            return "unsafe"
    return "function" if is_fix else None


def _extract_parametrize_argnames(decorators: list[ast.expr]) -> set[str] | None:
    """Extract parameter names supplied by @pytest.mark.parametrize; return None on usefixtures."""
    names: set[str] = set()
    for dec in decorators:
        call = dec if isinstance(dec, ast.Call) else None
        func_target = call.func if call is not None else dec
        attr_name = (
            func_target.attr
            if isinstance(func_target, ast.Attribute)
            else func_target.id if isinstance(func_target, ast.Name) else ""
        )
        if attr_name == "usefixtures":
            return None
        if attr_name == "parametrize" and call is not None:
            argnames_node = call.args[0] if call.args else None
            if argnames_node is None:
                for kw in call.keywords:
                    if kw.arg == "argnames":
                        argnames_node = kw.value
                        break
            if isinstance(argnames_node, ast.Constant) and isinstance(argnames_node.value, str):
                for part in argnames_node.value.split(","):
                    stripped = part.strip()
                    if stripped:
                        names.add(stripped)
            elif isinstance(argnames_node, (ast.List, ast.Tuple)):
                for elt in argnames_node.elts:
                    if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                        names.add(elt.value.strip())
    return names


def _fn_param_names(fn: ast.FunctionDef | ast.AsyncFunctionDef, *, drop_self: bool = False) -> list[str]:
    all_args = [*fn.args.posonlyargs, *fn.args.args, *fn.args.kwonlyargs]
    names = [a.arg for a in all_args]
    if drop_self and names and names[0] in ("self", "cls"):
        names = names[1:]
    return names


def hash_python_test_file(
    source: str,
    filename: str = "<string>",
    repo_root: Path | None = None,
) -> dict | None:
    """Decompose a Python test file into a shared skeleton plus per-test normalized AST bodies.

    Soundness fail-open rules (strict allowlist):
    1. Bails out (returns None) on ANY non-allowlisted import (only repository modules inside
       `repo_root`, `pytest` without `monkeypatch`/`MonkeyPatch`, or pure stdlib `math`/`typing`/
       `dataclasses` are allowed), `global`/`nonlocal`, mutable default argument, non-`self`
       attribute write, `setattr`/`delattr`/`globals` call, non-`Test*` class, control-flow block
       (`if`/`try`/`for`) at top-level/class-level, class attribute assignment on `Test*`, or
       non-literal module binding.
    2. Bails out on ANY non-function-scoped fixture (module/class/package/session/dynamic),
       `usefixtures`/`pytestmark`, or test/fixture parameter not proven to be a local pure
       function-scoped fixture or `@pytest.mark.parametrize` parameter.
    3. Keeps any `test*` function in `skeleton` when it carries a fixture decorator OR its name is
       referenced anywhere outside its own body (fixture injection, helper call `test_a()`, etc.).
    4. Returns None on duplicate test names or when zero isolated test bodies remain.
    """
    tree = ast.parse(source, filename=filename)
    if _file_has_unsafe_shared_state(tree, filename=filename, repo_root=repo_root):
        return None

    # First pass: validate all fixtures in the file and collect proven local function-scoped fixtures.
    local_func_fixtures: set[str] = set()
    fixture_nodes: list[tuple[ast.FunctionDef | ast.AsyncFunctionDef, bool]] = []
    for stmt in tree.body:
        if isinstance(stmt, ast.Assign):
            for t in stmt.targets:
                if isinstance(t, ast.Name) and t.id == "pytestmark":
                    return None
        elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name) and stmt.target.id == "pytestmark":
            return None
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            scope = _fixture_decorator_scope(stmt)
            if scope == "unsafe":
                return None
            if scope == "function":
                local_func_fixtures.add(stmt.name)
                fixture_nodes.append((stmt, False))
        elif isinstance(stmt, ast.ClassDef) and stmt.name.startswith("Test"):
            if _extract_parametrize_argnames(stmt.decorator_list) is None:
                return None
            for member in stmt.body:
                if isinstance(member, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    scope = _fixture_decorator_scope(member)
                    if scope == "unsafe":
                        return None
                    if scope == "function":
                        local_func_fixtures.add(member.name)
                        fixture_nodes.append((member, True))

    # Every local fixture may only request other local function-scoped fixtures (no conftest/shared fixtures)
    for fnode, is_method in fixture_nodes:
        for pname in _fn_param_names(fnode, drop_self=is_method):
            if pname not in local_func_fixtures:
                return None

    total_refs = _collect_external_name_refs(tree)
    skeleton: list[str] = []
    bodies: dict[str, str] = {}

    def is_referenced_elsewhere(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
        own = _collect_own_refs(fn).get(fn.name, 0)
        return total_refs.get(fn.name, 0) > own

    def is_immutable_binding(stmt: ast.stmt) -> bool:
        if isinstance(stmt, ast.Assign):
            return _is_immutable_py_expr(stmt.value)
        if isinstance(stmt, ast.AnnAssign):
            return stmt.value is None or _is_immutable_py_expr(stmt.value)
        return False

    def is_docstring_expr(stmt: ast.stmt) -> bool:
        return (
            isinstance(stmt, ast.Expr)
            and isinstance(stmt.value, ast.Constant)
            and isinstance(stmt.value.value, str)
        )

    for stmt in tree.body:
        if isinstance(stmt, (ast.Import, ast.ImportFrom, ast.Pass)) or is_docstring_expr(stmt):
            skeleton.append(_dump(stmt))
            continue
        if is_immutable_binding(stmt):
            skeleton.append(_dump(stmt))
            continue
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if not stmt.name.startswith("test"):
                skeleton.append(_dump(stmt))
                continue
            if _has_fixture_decorator(stmt) or is_referenced_elsewhere(stmt):
                skeleton.append(_dump(stmt))
                continue
            param_names = _extract_parametrize_argnames(stmt.decorator_list)
            if param_names is None:
                return None
            for pname in _fn_param_names(stmt, drop_self=False):
                if pname not in local_func_fixtures and pname not in param_names:
                    return None
            if stmt.name in bodies:
                return None
            skeleton.append(f"test_hdr:{_fn_header(stmt)}")
            bodies[stmt.name] = sha16(_dump(stmt))
            continue
        if isinstance(stmt, ast.ClassDef) and stmt.name.startswith("Test"):
            cls_params = _extract_parametrize_argnames(stmt.decorator_list)
            if cls_params is None:
                return None
            bases = [_dump(b) for b in stmt.bases]
            keywords = [_dump(kw) for kw in stmt.keywords]
            decs = [_dump(d) for d in stmt.decorator_list]
            tparams = [_dump(tp) for tp in getattr(stmt, "type_params", ())]
            doc = ast.get_docstring(stmt, clean=False)
            member_skel: list[str] = []
            for member in stmt.body:
                if isinstance(member, ast.Pass) or is_docstring_expr(member):
                    member_skel.append(_dump(member))
                    continue
                if isinstance(member, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    if not member.name.startswith("test"):
                        member_skel.append(_dump(member))
                        continue
                    if _has_fixture_decorator(member) or is_referenced_elsewhere(member):
                        member_skel.append(_dump(member))
                        continue
                    m_params = _extract_parametrize_argnames(member.decorator_list)
                    if m_params is None:
                        return None
                    allowed_params = local_func_fixtures | cls_params | m_params
                    for pname in _fn_param_names(member, drop_self=True):
                        if pname not in allowed_params:
                            return None
                    key = f"{stmt.name}.{member.name}"
                    if key in bodies:
                        return None
                    member_skel.append(f"test_hdr:{_fn_header(member)}")
                    bodies[key] = sha16(_dump(member))
                    continue
                # Any class attribute binding or control flow inside Test* bails out
                return None
            skeleton.append(
                f"test_class:{stmt.name}:tparams={tparams}:decs={decs}"
                f":bases={bases}:kw={keywords}:doc={doc!r}:body={member_skel}"
            )
            continue
        # Any other top-level statement (non-Test class, if/try/for, mutable assign, call) bails out
        return None

    if not bodies:
        return None
    return {"skeleton": sha16("\n".join(skeleton)), "bodies": bodies}


def batch_hash(repo_root: Path, rel_paths: list[str]) -> dict[str, dict | None]:
    out: dict[str, dict | None] = {}
    for rel in rel_paths:
        full = repo_root / rel
        if not full.is_file():
            out[rel] = None
            continue
        try:
            out[rel] = hash_python_source(full.read_text(encoding="utf-8"), rel)
        except (OSError, SyntaxError, UnicodeDecodeError):
            out[rel] = None
    return out


def batch_hash_test_files(repo_root: Path, rel_paths: list[str]) -> dict[str, dict | None]:
    out: dict[str, dict | None] = {}
    for rel in rel_paths:
        full = repo_root / rel
        if not full.is_file():
            out[rel] = None
            continue
        try:
            out[rel] = hash_python_test_file(full.read_text(encoding="utf-8"), rel, repo_root=repo_root)
        except (OSError, SyntaxError, UnicodeDecodeError):
            out[rel] = None
    return out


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

    h_comment = hash_python_source("# top comment\n\n" + base.replace("x * 2", "x * 2  # hi"))
    assert h_comment == h0, "Comment edit should not change hashes"

    h_b = hash_python_source(base.replace("x * 2", "x * 3"))
    assert h_b["functions"]["b"] != h0["functions"]["b"]
    assert h_b["functions"]["a"] == h0["functions"]["a"]
    assert h_b["module"] == h0["module"]

    h_tax = hash_python_source(base.replace("TAX = 0.08", "TAX = 0.15"))
    assert h_tax["module"] != h0["module"]
    assert h_tax["functions"]["a"] == h0["functions"]["a"]

    h_sub = hash_python_source(
        base.replace("class Child(Base):\n    pass", "class Child(Base):\n    def run(self): return 9")
    )
    assert h_sub["module"] != h0["module"]

    dc_a = "from dataclasses import dataclass\n@dataclass(frozen=False)\nclass Item:\n    x: int\n"
    dc_b = "from dataclasses import dataclass\n@dataclass(frozen=True)\nclass Item:\n    x: int\n"
    assert hash_python_source(dc_a)["module"] != hash_python_source(dc_b)["module"]

    mc_a = "class M1(type): pass\nclass M2(type): pass\nclass C(metaclass=M1):\n    pass\n"
    mc_b = "class M1(type): pass\nclass M2(type): pass\nclass C(metaclass=M2):\n    pass\n"
    assert hash_python_source(mc_a)["module"] != hash_python_source(mc_b)["module"]

    prop_a = "class Box:\n    def val(self): return 1\n"
    prop_b = "class Box:\n    @property\n    def val(self): return 1\n"
    assert hash_python_source(prop_a)["module"] != hash_python_source(prop_b)["module"]

    ret_a = "def api(x: int) -> int:\n    return x\n"
    ret_b = "def api(x: int) -> str:\n    return x\n"
    assert hash_python_source(ret_a)["module"] != hash_python_source(ret_b)["module"]

    dup_a = "def f():\n    return 1\ndef f():\n    return 2\n"
    dup_b = "def f():\n    return 2\ndef f():\n    return 1\n"
    assert hash_python_source(dup_a)["functions"]["f"] != hash_python_source(dup_b)["functions"]["f"]

    cond = "FLAG = True\nif FLAG:\n    def guarded():\n        return 1\n"
    h_cond = hash_python_source(cond)
    assert "guarded" in h_cond["functions"]
    assert (
        hash_python_source(cond.replace("return 1", "return 2"))["functions"]["guarded"]
        != h_cond["functions"]["guarded"]
    )

    doc_a = 'def endpoint():\n    """v1 docs"""\n    return 1\n'
    doc_b = 'def endpoint():\n    """v2 docs"""\n    return 1\n'
    assert hash_python_source(doc_a)["module"] != hash_python_source(doc_b)["module"]

    tp_a = "def ident[T: int](x: T) -> T:\n    return x\n"
    tp_b = "def ident[T: str](x: T) -> T:\n    return x\n"
    assert hash_python_source(tp_a)["module"] != hash_python_source(tp_b)["module"]

    tf_a = (
        "def _helper(x):\n    return x + 1\n"
        "def test_one():\n    assert _helper(1) == 2\n"
        "def test_two():\n    assert _helper(2) == 3\n"
    )
    tb0 = hash_python_test_file(tf_a)
    assert tb0 is not None
    tb_edit_one = hash_python_test_file(tf_a.replace("== 2", "== 20"))
    assert tb_edit_one is not None
    assert tb_edit_one["skeleton"] == tb0["skeleton"]
    assert tb_edit_one["bodies"]["test_one"] != tb0["bodies"]["test_one"]
    assert tb_edit_one["bodies"]["test_two"] == tb0["bodies"]["test_two"]
    tb_edit_helper = hash_python_test_file(tf_a.replace("x + 1", "x + 2"))
    assert tb_edit_helper is not None
    assert tb_edit_helper["skeleton"] != tb0["skeleton"]

    fix_a = (
        "import pytest\n"
        "@pytest.fixture\n"
        "def test_user():\n    return 'v1'\n"
        "def test_consumer(test_user):\n    assert test_user == 'v1'\n"
    )
    fb0 = hash_python_test_file(fix_a)
    fb1 = hash_python_test_file(fix_a.replace("return 'v1'", "return 'v2'"))
    assert fb0 is not None and fb1 is not None
    assert "test_user" not in fb0["bodies"]
    assert fb0["skeleton"] != fb1["skeleton"]

    call_a = "def test_a():\n    return 1\ndef test_b():\n    assert test_a() == 1\n"
    cb0 = hash_python_test_file(call_a)
    cb1 = hash_python_test_file(call_a.replace("return 1", "return 2"))
    assert cb0 is not None and cb1 is not None
    assert "test_a" not in cb0["bodies"]
    assert cb0["skeleton"] != cb1["skeleton"]

    mut_src = "STATE = {}\ndef test_a():\n    STATE['x'] = 1\ndef test_b():\n    assert not STATE\n"
    assert hash_python_test_file(mut_src) is None

    # Non-Test class state, helper global mutation, mutable default args, builtins/vars/imported-mod mutations all bail out
    assert hash_python_test_file("class Fake:\n    rows = []\ndef test_a():\n    Fake.rows.append(1)\n") is None
    assert hash_python_test_file("n = 0\ndef bump():\n    global n\n    n += 1\ndef test_a():\n    bump()\n") is None
    assert hash_python_test_file("def h(buf=[]):\n    return buf\ndef test_a():\n    assert h() == []\n") is None
    assert hash_python_test_file("import builtins\ndef test_a():\n    builtins.setattr(object(), 'x', 1)\n") is None
    assert hash_python_test_file("from builtins import setattr as sa\ndef test_a():\n    sa(object(), 'x', 1)\n") is None
    assert hash_python_test_file("import some_mod\ndef test_a():\n    some_mod.STATE.append(1)\n") is None
    assert hash_python_test_file("def test_a():\n    vars()['x'] = 1\n") is None
    assert hash_python_test_file("import random\ndef test_a():\n    random.seed(1)\n") is None
    assert hash_python_source("def box(): pass\ndef put(v):\n    b = box\n    b.v = v\n")["stateless"] is False
    assert hash_python_source("def box(): pass\ndef put(v, b=box):\n    b.v = v\n")["stateless"] is False
    assert hash_python_source("def put(v, b=[]):\n    b.append(v)\n")["stateless"] is False
    assert hash_python_source("def add(a, b=1):\n    return a + b\n")["stateless"] is True

    print("sfci python hasher self-test passed (28/28 invariants).")


if __name__ == "__main__":
    if "--self-test" in sys.argv:
        self_test()
    elif "--batch-test-bodies" in sys.argv:
        idx = sys.argv.index("--batch-test-bodies")
        root = Path(sys.argv[idx + 1]) if idx + 1 < len(sys.argv) else Path.cwd()
        paths = json.loads(sys.stdin.read())
        print(json.dumps(batch_hash_test_files(root, paths)))
    elif "--test-bodies" in sys.argv:
        idx = sys.argv.index("--test-bodies")
        fname = sys.argv[idx + 1] if idx + 1 < len(sys.argv) else "<stdin>"
        root = Path(sys.argv[idx + 2]) if idx + 2 < len(sys.argv) else None
        print(json.dumps(hash_python_test_file(sys.stdin.read(), fname, repo_root=root)))
    elif "--batch" in sys.argv:
        idx = sys.argv.index("--batch")
        root = Path(sys.argv[idx + 1]) if idx + 1 < len(sys.argv) else Path.cwd()
        paths = json.loads(sys.stdin.read())
        print(json.dumps(batch_hash(root, paths)))
    elif "--stdin" in sys.argv:
        idx = sys.argv.index("--stdin")
        fname = sys.argv[idx + 1] if idx + 1 < len(sys.argv) else "<stdin>"
        print(json.dumps(hash_python_source(sys.stdin.read(), fname)))
    elif len(sys.argv) > 1:
        p = Path(sys.argv[1])
        print(json.dumps(hash_python_source(p.read_text(), str(p)), indent=2))
    else:
        print("Usage: hasher.py --self-test | --batch <repo_root> | --stdin <filename> | --test-bodies <filename> | --batch-test-bodies <repo_root> | <file.py>")
