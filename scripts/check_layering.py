#!/usr/bin/env python3
"""Check include boundaries between shared libraries, tauEDGE-only code and apps.

Rules:
  libs/.../tau_<name>/  may include <tau/<name>/...>, <pace/...> and system/standard headers only:
                    proxy and vpn may use tau/transfer contracts. WAVE may use FIN and transfer.
                    No edge/ code or glaze.
  edge/core/        may not include other edge modules (dependency direction is module -> core).
  edge/config/      may include edge/core only.
  edge/backend/     may include edge/config and edge/core. The node owns application and listeners.
  edge/route/       may include edge/core only: rules, the router, sniffing and the DNS client sit on the core
                    contracts (core sees the DNS client only through edge/core/resolver.hpp).
  edge/services/X/  may include core and its own headers. The node connects different services.
                    Gateway forwards through core contracts, without directly using tau_* libraries.
  edge/node/        may include edge/backend, edge/config, edge/route, edge/services and edge/core: it assembles a node from a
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
            allowed = (f"tau/{name}/",)
            if name in ("proxy", "vpn"):
                allowed += ("tau/transfer/",)
            if name == "wave":
                allowed += ("tau/tun/",)
                if file.name == "peer_path.hpp":
                    allowed += ("tau/transfer/",)
            if header.startswith("tau/") and not header.startswith(allowed):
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
    "backend": ("config", "core"),
    "node": ("backend", "config", "route", "services", "core"),
    **{
        f"services/{service.name}": ("core",)
        for service in sorted((ROOT / "edge" / "services").glob("*"))
        if service.is_dir()
    },
}


def check_edge_modules(violations: list[str]) -> None:
    for module, allowed in EDGE_ALLOWED.items():
        directory = ROOT / "edge" / module
        permitted = tuple(f"edge/{name}/" for name in (module, *allowed))
        for file in sources(directory):
            for header in INCLUDE.findall(file.read_text(encoding="utf-8")):
                if ".." in pathlib.PurePosixPath(header).parts:
                    base = ROOT if header.startswith(("edge/", "apps/")) else file.parent
                    resolved = (base / header).resolve()
                    if resolved.is_relative_to(ROOT):
                        header = resolved.relative_to(ROOT).as_posix()
                if module == "services/gateway" and header.startswith("tau/"):
                    violations.append(f"{file.relative_to(ROOT)}: use edge/core instead of <{header}> in gateway")
                elif header.startswith("apps/") or (header.startswith("edge/") and not header.startswith(permitted)):
                    violations.append(
                        f"{file.relative_to(ROOT)}: edge/{module} may not include <{header}> "
                        f"(allowed: {', '.join(['edge/' + module, *('edge/' + name for name in allowed)])})"
                    )


def main() -> int:
    violations: list[str] = []
    for name in ("tau_tun", "tau_port", "tau_wave", "tau_tide/tau_transfer",
                 "tau_tide/tau_proxy", "tau_tide/tau_vpn"):
        library = ROOT / "libs" / name
        if not (library / "xmake.lua").is_file():
            violations.append(f"Missing {name}. Run git submodule update --init --recursive")
            continue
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
