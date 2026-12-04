#!/usr/bin/env python3
"""
Third migration pass: restore module-level constants (regex/dict/list/set
literals) that the class/function-only AST extraction in _extract.py
silently dropped, and wire them to every file that references them.
"""
import ast
import os

ROOT = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(ROOT, "_source_CrossForge.py")
PKG = os.path.join(ROOT, "crossforge")

src_lines = open(SRC, encoding="utf-8").readlines()

# name -> (owner file relative to crossforge/, [consumer files relative to crossforge/])
PLACEMENT = {
    "_PHASE_COLORS":          ("core/logging_utils.py", []),
    "_PHASE_ICONS":           ("core/logging_utils.py", []),
    "_DYNAMIC_TOKEN_RE":      ("core/utils.py", []),
    "_AUTH_SUCCESS_RE":       ("core/utils.py", ["engines/analysis/cookie_policy_analyzer.py",
                                                  "engines/victim/session_manager.py"]),
    "_AUTH_FAIL_RE":          ("core/utils.py", ["engines/analysis/cookie_policy_analyzer.py"]),
    "_STATIC_EXT_RE":         ("modules/reconnaissance/static_crawler.py", []),
    "_STATE_CHANGE_METHODS":  ("core/utils.py", ["modules/endpoint_discovery/endpoint_normalizer.py",
                                                  "third_party/legacy_http_forgery_engines.py"]),
    "_TOKEN_FIELD_NAMES":     ("engines/analysis/csrf_token_analyzer.py",
                                ["modules/reconnaissance/workflow_mapper.py",
                                 "engines/victim/session_manager.py"]),
    "_D5_SUCCESS_RE":         ("modules/csrf_detection/detection_pipeline.py", []),
    "_L3_SUCCESS_RE":         ("engines/analysis/confidence_engine.py", []),
    "_L3_REJECT_RE":          ("engines/analysis/confidence_engine.py", []),
    "_USER_AGENTS":           ("core/http_client.py", []),
    "_JS_API_RE":             ("modules/reconnaissance/spa_discovery.py", []),
    "_JS_ROUTE_RE":           ("modules/reconnaissance/spa_discovery.py", []),
    "_JS_API_V_RE":           ("modules/reconnaissance/spa_discovery.py", []),
    "_OPENAPI_PATHS":         ("modules/reconnaissance/spa_discovery.py", []),
    "_STATIC_EXT_LOADER_RE":  ("modules/endpoint_discovery/external_loader.py", []),
    "_MEDIA_PATH_LOADER_RE":  ("modules/endpoint_discovery/external_loader.py", []),
    "_HIGH_RISK_CSRF_RE":     ("modules/endpoint_discovery/external_loader.py", []),
}

# Locate each constant's exact source span via AST (top-level Assign nodes only).
tree = ast.parse("".join(src_lines), filename=SRC)
spans = {}
for node in tree.body:
    if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
        nm = node.targets[0].id
        if nm in PLACEMENT:
            spans[nm] = (node.lineno, node.end_lineno)

missing = set(PLACEMENT) - set(spans)
if missing:
    raise SystemExit(f"could not locate source for: {missing}")

# Group constants by owner file (preserve original order within a file).
by_owner = {}
for name, (owner, consumers) in PLACEMENT.items():
    by_owner.setdefault(owner, []).append(name)

for owner, names in by_owner.items():
    names.sort(key=lambda n: spans[n][0])
    path = os.path.join(PKG, owner)
    text = open(path, encoding="utf-8").read()
    block = []
    for n in names:
        s, e = spans[n]
        block.append("".join(src_lines[s - 1:e]).rstrip())
    block_text = "\n\n# --- restored module-level constants (auto-wired) ---\n" + "\n\n".join(block) + "\n"
    # Insert right after the "cross-module imports (auto-wired)" block if present,
    # else right after the extraction docstring.
    marker = "# --- cross-module imports (auto-wired) ---"
    if marker in text:
        # insert after the contiguous import block that follows the marker
        idx = text.index(marker)
        rest = text[idx:]
        lines = rest.split("\n")
        i = 1
        while i < len(lines) and (lines[i].startswith("from ") or lines[i].startswith("import ") or lines[i].strip() == ""):
            i += 1
        insert_pos = idx + len("\n".join(lines[:i]))
        new_text = text[:insert_pos] + block_text + text[insert_pos:]
    else:
        # after the module docstring
        lines = text.split("\n")
        insert_at = 0
        if lines and lines[0].startswith('"""'):
            for i in range(1, len(lines)):
                if lines[i].strip().endswith('"""'):
                    insert_at = i + 1
                    break
        lines[insert_at:insert_at] = block_text.split("\n")
        new_text = "\n".join(lines)
    open(path, "w", encoding="utf-8").write(new_text)
    print(f"placed {names} in {owner}")

# Now wire imports into consumer files.
for name, (owner, consumers) in PLACEMENT.items():
    owner_mod = "crossforge." + owner[:-3].replace("/", ".")
    for c in consumers:
        path = os.path.join(PKG, c)
        text = open(path, encoding="utf-8").read()
        import_line = f"from {owner_mod} import {name}"
        if import_line in text:
            continue
        marker = "# --- cross-module imports (auto-wired) ---"
        if marker in text:
            idx = text.index(marker) + len(marker)
            text = text[:idx] + "\n" + import_line + text[idx:]
        else:
            lines = text.split("\n")
            insert_at = 0
            if lines and lines[0].startswith('"""'):
                for i in range(1, len(lines)):
                    if lines[i].strip().endswith('"""'):
                        insert_at = i + 1
                        break
            lines[insert_at:insert_at] = ["", "# --- cross-module imports (auto-wired) ---", import_line, ""]
            text = "\n".join(lines)
        open(path, "w", encoding="utf-8").write(text)
        print(f"wired {name} into {c}")

print("done")
