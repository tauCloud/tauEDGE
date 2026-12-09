-- tauEDGE: edge networking core (proxy protocols, account virtual networks, egress gateway).
-- Layout: libs/ holds shared libraries that only depend on PACE and permissive third-party code;
-- edge/ holds tauEDGE-only logic (tauedge_core); apps/ holds the executables.
set_project("tauedge")
set_version("0.1.0")
set_xmakever("3.0.0")

add_rules("mode.debug", "mode.release", "mode.releasedbg")
set_languages("cxx23")
set_warnings("allextra")
set_encodings("utf-8")
if is_plat("windows") then
    add_cxxflags("/Zc:preprocessor", "/permissive-", "/Zc:lambda", "/Zc:__cplusplus")
    -- The release CRT in every mode. A debug build would otherwise build its packages with -MDd -O2, and MSVC 14.52
    -- rejects PACE 1.0.0's gateway in that combination (C4737 "unable to perform required tail call").
    set_runtimes("MD")
end
if is_plat("android") then
    -- tauedge_core and the shared libraries are static archives linked into libtauedge.so. The NDK compiles PIE by
    -- default, whose thread_local accesses (local-exec TLS) cannot be linked into a shared object.
    add_cxflags("-fPIC")
end

option("tests", {default = true, showmenu = true, description = "Build unit tests"})
option("fuzz", {default = false, showmenu = true, description = "Build the libFuzzer targets (clang)"})

-- PACE's package recipe lives in TabNahida/repo-xmake. For a local checkout set
-- PACE_PACKAGE_SOURCEDIR=/path/to/PACE before `xmake f`.
add_repositories("tab-repo https://github.com/TabNahida/repo-xmake.git")
add_requires("pace 1.0.0", {configs = {
    cxxstandard = "cxx23", -- same standard as tauEDGE (TabNahida/PACE#41)
    runtimes = is_plat("windows") and "MD" or nil, -- see set_runtimes above
    tls = true, crypto = "openssl", certificate_compression = "brotli",
    quic = true,
    http2 = true, http3 = true, websocket = true,
    dns = true, proxy = true,
}})
add_requires("glaze v9.1.0")
if has_config("tests") then
    add_requires("doctest")
end

includes("libs/tau_tun", "libs/tau_proxy", "libs/tau_vpn", "edge", "apps/tauedge", "apps/libtauedge")
