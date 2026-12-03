#!/usr/bin/env python3
"""Check include boundaries between shared libraries, tauEDGE-only code and apps.

Rules:
  libs/tau_<name>/  may include <tau/<name>/...>, <pace/...> and system/standard headers only:
                    no other tau_* library, no edge/ code, no glaze.
  edge/core/        may not include other edge modules (dependency direction is module -> core).
Exit status 1 lists every violation.
"""
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
INCLUDE = re.compile(r'^\s*#\s*include\s*[<"]([^>"]+)[>"]', re.MULTILINE)
SOURCES = ("*.hpp", "*.cpp", "*.h", "*.ipp")


def sources(directory: pathlib.Path):
    for pattern in SOURCES:
        yield from directory.rglob(pattern)


def check_library(library: pathlib.Path, violations: list[str]) -> None:
    name = library.name.removeprefix("tau_")
    for file in sources(library):
        for header in INCLUDE.findall(file.read_text(encoding="utf-8")):
            relative = file.relative_to(ROOT)
            if header.startswith("tau/") and not header.startswith(f"tau/{name}/"):
                violations.append(f"{relative}: shared library includes another library: <{header}>")
            elif header.startswith(("edge/", "apps/")):
                violations.append(f"{relative}: shared library includes tauEDGE code: <{header}>")
            elif header.startswith("glaze/"):
                violations.append(f"{relative}: shared library includes glaze: <{header}>")
            elif header.startswith("../") or "/../" in header:
                violations.append(f"{relative}: relative include escapes the library: \"{header}\"")


def check_edge_core(violations: list[str]) -> None:
    core = ROOT / "edge" / "core"
    for file in sources(core):
        for header in INCLUDE.findall(file.read_text(encoding="utf-8")):
            if header.startswith("edge/") and not header.startswith("edge/core/"):
                violations.append(f"{file.relative_to(ROOT)}: edge/core includes another edge module: <{header}>")


def main() -> int:
    violations: list[str] = []
    for library in sorted((ROOT / "libs").glob("tau_*")):
        if library.is_dir():
            check_library(library, violations)
    check_edge_core(violations)
    for violation in violations:
        print(violation)
    if violations:
        print(f"{len(violations)} layering violation(s)")
        return 1
    print("layering ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
