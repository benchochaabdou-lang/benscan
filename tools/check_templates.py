#!/usr/bin/env python3
"""Regression check for Python format placeholders used by BenScan navigation."""
import ast
import string
from pathlib import Path

source_path = Path("app/src/main/python/benscan_app.py")
source = source_path.read_text(encoding="utf-8")
tree = ast.parse(source, filename=str(source_path))

nav_template = None
for node in tree.body:
    if isinstance(node, ast.Assign) and any(
        isinstance(target, ast.Name) and target.id == "NAV"
        for target in node.targets
    ):
        nav_template = ast.literal_eval(node.value)
        break

if not isinstance(nav_template, str):
    raise SystemExit("FAIL: NAV template not found or is not a literal string")

required = {
    field for _, field, _, _ in string.Formatter().parse(nav_template)
    if field is not None
}
checked = 0
for node in ast.walk(tree):
    if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute):
        continue
    if node.func.attr != "format" or not isinstance(node.func.value, ast.Name):
        continue
    if node.func.value.id != "NAV":
        continue
    supplied = {kw.arg for kw in node.keywords if kw.arg is not None}
    missing = required - supplied
    if missing:
        raise SystemExit(
            f"FAIL: NAV.format call at line {node.lineno} misses: {', '.join(sorted(missing))}"
        )
    checked += 1

if checked != 3:
    raise SystemExit(f"FAIL: expected 3 NAV.format call sites, found {checked}")

compile(source, str(source_path), "exec")
print(f"PASS: {checked} NAV.format call sites supply all keys: {', '.join(sorted(required))}")
print("PASS: benscan_app.py Python syntax")
