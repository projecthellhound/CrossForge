#!/usr/bin/env python3
"""
Second migration pass: resolve cross-module references created by _extract.py.

For every generated file under crossforge/, find Name loads that refer to a
symbol defined in a *different* generated file (per the same MAP used for
extraction) and insert the appropriate `from crossforge.x.y import Name`
import line. Names that are bound locally anywhere in the file (as a class,
function, assignment target, for-target, with-target, comprehension target,
or function parameter) are left alone even if a same-named symbol exists
elsewhere, to avoid shadowing bugs.
"""
import ast
import builtins
import os

ROOT = os.path.dirname(os.path.abspath(__file__))
PKG = os.path.join(ROOT, "crossforge")

# path (relative to crossforge/) -> dotted module
def mod_name(relpath: str) -> str:
    noext = relpath[:-3] if relpath.endswith(".py") else relpath
    return "crossforge." + noext.replace("/", ".")

# Rebuild the same MAP as _extract.py (kept in sync manually).
_extract_src = open(os.path.join(ROOT, "_extract.py")).read()
_map_src = _extract_src.split("MAP = {", 1)[1].split("\n}\n", 1)[0]
MAP = eval("{" + _map_src + "\n}")
LEGACY_FILE = "third_party/legacy_http_forgery_engines.py"
SYMBOL_MODULE = {}
for name, target in MAP.items():
    if target == "LEGACY":
        target = LEGACY_FILE
    SYMBOL_MODULE[name] = mod_name(target)

BUILTIN_NAMES = set(dir(builtins))

def collect_bound_names(tree):
    bound = set()
    class V(ast.NodeVisitor):
        def visit_FunctionDef(self, node):
            bound.add(node.name)
            for a in node.args.args + node.args.kwonlyargs + node.args.posonlyargs:
                bound.add(a.arg)
            if node.args.vararg: bound.add(node.args.vararg.arg)
            if node.args.kwarg: bound.add(node.args.kwarg.arg)
            self.generic_visit(node)
        visit_AsyncFunctionDef = visit_FunctionDef
        def visit_ClassDef(self, node):
            bound.add(node.name)
            self.generic_visit(node)
        def visit_Assign(self, node):
            for t in node.targets:
                self._bind_target(t)
            self.generic_visit(node)
        def visit_AnnAssign(self, node):
            self._bind_target(node.target)
            self.generic_visit(node)
        def visit_AugAssign(self, node):
            self._bind_target(node.target)
            self.generic_visit(node)
        def visit_For(self, node):
            self._bind_target(node.target)
            self.generic_visit(node)
        def visit_With(self, node):
            for item in node.items:
                if item.optional_vars:
                    self._bind_target(item.optional_vars)
            self.generic_visit(node)
        def visit_ExceptHandler(self, node):
            if node.name:
                bound.add(node.name)
            self.generic_visit(node)
        def visit_comprehension(self, node):
            self._bind_target(node.target)
            self.generic_visit(node)
        def visit_Import(self, node):
            for a in node.names:
                bound.add((a.asname or a.name).split(".")[0])
        def visit_ImportFrom(self, node):
            for a in node.names:
                bound.add(a.asname or a.name)
        def visit_Global(self, node):
            pass
        def visit_Lambda(self, node):
            for a in node.args.args + node.args.kwonlyargs + node.args.posonlyargs:
                bound.add(a.arg)
            self.generic_visit(node)
        def visit_NamedExpr(self, node):
            self._bind_target(node.target)
            self.generic_visit(node)
        def _bind_target(self, t):
            if isinstance(t, ast.Name):
                bound.add(t.id)
            elif isinstance(t, (ast.Tuple, ast.List)):
                for e in t.elts:
                    self._bind_target(e)
            elif isinstance(t, ast.Starred):
                self._bind_target(t.value)
    V().visit(tree)
    return bound

def collect_loaded_names(tree):
    loaded = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
            loaded.add(node.id)
    return loaded

report = []
for dirpath, _, filenames in os.walk(PKG):
    for fn in filenames:
        if not fn.endswith(".py"):
            continue
        full = os.path.join(dirpath, fn)
        rel = os.path.relpath(full, PKG)
        this_mod = mod_name(rel)
        src = open(full, encoding="utf-8").read()
        try:
            tree = ast.parse(src, filename=full)
        except SyntaxError as e:
            report.append(f"SYNTAX ERROR in {rel}: {e}")
            continue
        bound = collect_bound_names(tree) | BUILTIN_NAMES
        loaded = collect_loaded_names(tree)
        needed = {}
        for name in sorted(loaded - bound):
            mod = SYMBOL_MODULE.get(name)
            if mod and mod != this_mod:
                needed.setdefault(mod, set()).add(name)
        if not needed:
            continue
        lines = src.split("\n")
        # insert right after the module docstring (first triple-quoted block)
        insert_at = 0
        if lines and lines[0].startswith('"""'):
            for i in range(1, len(lines)):
                if lines[i].strip().endswith('"""'):
                    insert_at = i + 1
                    break
        import_block = ["", "# --- cross-module imports (auto-wired) ---"]
        for mod in sorted(needed):
            names = ", ".join(sorted(needed[mod]))
            import_block.append(f"from {mod} import {names}")
        import_block.append("")
        lines[insert_at:insert_at] = import_block
        open(full, "w", encoding="utf-8").write("\n".join(lines))
        report.append(f"wired {rel}: " + "; ".join(f"{m} -> {','.join(sorted(n))}" for m, n in needed.items()))

print("\n".join(report))
print(f"\n{len(report)} files touched/flagged.")
