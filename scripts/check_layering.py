#!/usr/bin/env python3
"""Check include boundaries between shared libraries, tauEDGE-only code and apps.

Rules:
  libs/tau_<name>/  may include <tau/<name>/...>, <pace/...> and system/standard headers only:
                    no other tau_* library, no edge/ code, no glaze.
  edge/core/        may not include other edge modules (dependency direction is module -> core).
  edge/config/      may include edge/core only.
  edge/route/       may include edge/core only: rules, the router, sniffing and the DNS client sit on the core
                    contracts (core sees the DNS client only through edge/core/resolver.hpp).
  edge/node/        may include edge/config, edge/route and edge/core: it assembles a running node from a
                    configuration, so configuration flows config -> node -> route/core and nothing below includes
                    the node.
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


# The edge modules each module may include besides itself.
EDGE_ALLOWED = {
    "core": (),
    "config": ("core",),
    "route": ("core",),
    "node": ("config", "route", "core"),
}


def check_edge_modules(violations: list[str]) -> None:
    for module, allowed in EDGE_ALLOWED.items():
        directory = ROOT / "edge" / module
        permitted = tuple(f"edge/{name}/" for name in (module, *allowed))
        for file in sources(directory):
            for header in INCLUDE.findall(file.read_text(encoding="utf-8")):
                if header.startswith("edge/") and not header.startswith(permitted):
                    violations.append(
                        f"{file.relative_to(ROOT)}: edge/{module} may not include <{header}> "
                        f"(allowed: {', '.join(['edge/' + module, *('edge/' + name for name in allowed)])})"
                    )


def main() -> int:
    violations: list[str] = []
    for library in sorted((ROOT / "libs").glob("tau_*")):
        if library.is_dir():
            check_library(library, violations)
    check_edge_modules(violations)
    for violation in violations:
        print(violation)
    if violations:
        print(f"{len(violations)} layering violation(s)")
        return 1
    print("layering ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
