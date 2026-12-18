-- tauEDGE: edge networking core (proxy protocols, account virtual networks, egress gateway).
-- Layout: libs/ holds shared libraries that only depend on PACE and permissive third-party code;
-- edge/ holds tauEDGE-only logic (tauedge_core); apps/ holds the executables.
set_project("tauedge")
set_version("0.1.0-alpha.1")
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

option("gateway_only", {default = false, showmenu = true, description = "Build only the edge gateway and its tests"})
option("tests", {default = true, showmenu = true, description = "Build unit tests"})
option("fuzz", {default = false, showmenu = true, description = "Build the libFuzzer targets (clang)"})

-- PACE's package recipe lives in TabNahida/repo-xmake. For a local checkout set
-- PACE_PACKAGE_SOURCEDIR=/path/to/PACE before `xmake f`.
add_repositories("tab-repo https://github.com/TabNahida/repo-xmake.git")
local pace_version = "1.2.1"
if is_plat("windows") and not os.getenv("PACE_PACKAGE_SOURCEDIR") then
    -- v1.2.1 plus the upstream MSVC C4737 fix in gateway/services.cpp. Drop when included in a release.
    pace_version = "c4ab01353346ebe5c4ac8e72a4d4031f81c0b43e"
end
add_requires("pace " .. pace_version, {configs = {
    cxxstandard = "cxx23", -- Match set_languages above. The PACE package defaults to cxx20.
    runtimes = is_plat("windows") and "MD" or nil, -- see set_runtimes above
    tls = true, crypto = "openssl", certificate_compression = "brotli",
    quic = true,
    http2 = true, http3 = true, websocket = true,
    dns = true, proxy = true,
}})
add_requires("glaze v9.1.0")
if not has_config("gateway_only") then
    -- The EAP-TLS exporter needs PACE's exact OpenSSL headers and library.
    -- A second top-level require races the private dependency on clean installs.
    add_requireconfs("pace.openssl3", {override = true, private = false})
    -- PACE also exports crypto itself. GNU ld needs its static archive after libssl.
    add_linkorders("tauedge_core", "pace_runtime", "ssl", "crypto")
end
if has_config("tests") then
    add_requires("doctest")
end

includes("libs/tau_transfer")
if has_config("gateway_only") then
    add_defines("TAUEDGE_GATEWAY_ONLY")
    -- The config parser needs the endpoint codec. Direct egress uses IP addresses and OS interface binding.
    -- Compile only those files, without the protocol clients, TUN device or TCP/IP stack.
    target("tauedge_addresses")
        set_kind("static")
        add_includedirs("libs/tau_tun/include", "libs/tau_proxy/include", {public = true})
        add_files("libs/tau_proxy/src/address.cpp", "libs/tau_tun/src/address.cpp",
                  "libs/tau_tun/src/prefix.cpp", "libs/tau_tun/src/route*.cpp")
        if is_plat("windows", "mingw") then
            add_syslinks("iphlpapi", "advapi32", "ws2_32", {public = true})
            add_defines("_WIN32_WINNT=0x0A00")
        end
    target_end()
    includes("edge", "apps/tauedge")
else
    includes("libs/tau_tun", "libs/tau_proxy", "libs/tau_vpn", "edge", "apps/tauedge", "apps/libtauedge")
end
