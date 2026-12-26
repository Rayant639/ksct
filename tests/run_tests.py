#!/usr/bin/env python3
"""tests/run_tests.py — offline KSCT test runner.

Concatenates tests/mock_executor.lua + ksct.lua + tests.lua into one file and
runs it on the Luau CLI. Exits 0 only when every check printed PASS.

luau binary lookup: LUAU_BIN env var, then `luau` on PATH, then the common
local install path C:/Users/lenovo/tools/luau/luau.exe.
Get it from https://github.com/luau-lang/luau/releases (luau-windows.zip).
"""
from __future__ import annotations

import os
import pathlib
import shutil
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
FALLBACK_LUAU = r"C:\Users\lenovo\tools\luau\luau.exe"


def find_luau() -> str:
    cand = os.environ.get("LUAU_BIN")
    if cand and pathlib.Path(cand).is_file():
        return cand
    which = shutil.which("luau")
    if which:
        return which
    if pathlib.Path(FALLBACK_LUAU).is_file():
        return FALLBACK_LUAU
    raise SystemExit("luau CLI not found: set LUAU_BIN or install luau-lang/luau releases")


def main() -> int:
    mock = (HERE / "mock_executor.lua").read_text(encoding="utf-8")
    tests = (HERE / "tests.lua").read_text(encoding="utf-8")
    ksct = (ROOT / "ksct.lua").read_text(encoding="utf-8")

    combined = mock + "\n\n-- ==== ksct.lua ====\n" + ksct + "\n\n-- ==== tests.lua ====\n" + tests

    work = pathlib.Path(tempfile.mkdtemp(prefix="ksct_tests_"))
    target = work / "combined.lua"
    target.write_text(combined, encoding="utf-8", newline="\n")

    proc = subprocess.run([find_luau(), str(target)], capture_output=True, text=True, timeout=120)
    out = (proc.stdout or "") + (proc.stderr or "")
    # keep the noise down: one line per check unless something failed
    for line in out.splitlines():
        if line.startswith(("PASS ", "FAIL ", "ALL PASS", "FAILURES")) or "Error" in line or "error" in line:
            print(line)

    passed = out.count("PASS ")
    failed = out.count("FAIL ")
    ok = proc.returncode == 0 and "ALL PASS" in out and failed == 0
    print(f"[run_tests] luau exit={proc.returncode} checks={passed + failed} pass={passed} fail={failed}")
    if not ok:
        print("---- full luau output ----")
        print(out)
        print("combined file kept at:", target)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
