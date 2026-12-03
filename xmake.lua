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
end

option("tests", {default = true, showmenu = true, description = "Build unit tests"})

-- PACE's package recipe lives in TabNahida/repo-xmake. For a local checkout set
-- PACE_PACKAGE_SOURCEDIR=/path/to/PACE before `xmake f`.
add_repositories("tab-repo https://github.com/TabNahida/repo-xmake.git")
add_requires("pace 1.0.0-beta.1", {configs = {
    cxxstandard = "cxx23", -- same standard as tauEDGE (TabNahida/PACE#41)
    tls = true, native_tls = true, crypto = "openssl", certificate_compression = "brotli",
    quic = true, quic_backend = "native",
    http2 = true, http3 = true, websocket = true,
    dns = true, proxy = true,
}})
add_requires("glaze v9.1.0")
if has_config("tests") then
    add_requires("doctest")
end

includes("libs/tau_tun", "libs/tau_proxy", "libs/tau_vpn", "edge", "apps/tauedge")
