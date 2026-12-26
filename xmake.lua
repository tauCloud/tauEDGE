-- tauEDGE: edge networking core (proxy protocols, account virtual networks, egress gateway).
-- Layout: libs/ pins upstream tauCloud components with their own licenses;
-- edge/ holds tauEDGE-only logic (tauedge_core); apps/ holds the executables.
set_project("tauedge")
set_version("0.1.0-alpha.2")
set_xmakever("3.0.0")

add_rules("mode.debug", "mode.release", "mode.releasedbg")
set_languages("cxx23")
set_warnings("allextra")
set_encodings("utf-8")
if is_plat("windows") then
    add_cxxflags("/Zc:preprocessor", "/permissive-", "/Zc:lambda", "/Zc:__cplusplus")
    -- Use the same CRT for the application and its static dependencies in every mode.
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
add_requires("pace 1.3.3", {configs = {
    cxxstandard = "cxx23", -- Match set_languages above. The PACE package defaults to cxx20.
    runtimes = is_plat("windows") and "MD" or nil, -- see set_runtimes above
    tls = true, crypto = "openssl", certificate_compression = "brotli",
    quic = true,
    http2 = true, http3 = true, websocket = true,
    dns = true, proxy = true, p2p = not has_config("gateway_only"),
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

local components = {"tau_tun", "tau_tide"}
if not has_config("gateway_only") then
    table.insert(components, "tau_port")
    table.insert(components, "tau_wave")
end
for _, name in ipairs(components) do
    if not os.isfile(path.join(os.projectdir(), "libs", name, "xmake.lua")) then
        raise("Missing " .. name .. ". Run git submodule update --init --recursive")
    end
end
includes("libs/tau_tide/tau_transfer")
if has_config("gateway_only") then
    add_defines("TAUEDGE_GATEWAY_ONLY")
    -- The config parser needs the endpoint codec. Direct egress uses IP addresses and OS interface binding.
    -- Compile only those files, without the protocol clients, TUN device or TCP/IP stack.
    target("tauedge_addresses")
        set_kind("static")
        add_includedirs("libs/tau_tun/include", "libs/tau_tide/tau_proxy/include", {public = true})
        add_files("libs/tau_tide/tau_proxy/src/address.cpp", "libs/tau_tun/src/address.cpp",
                  "libs/tau_tun/src/prefix.cpp", "libs/tau_tun/src/route*.cpp")
        if is_plat("windows", "mingw") then
            add_syslinks("iphlpapi", "advapi32", "ws2_32", {public = true})
            add_defines("_WIN32_WINNT=0x0A00")
        end
    target_end()
    includes("edge", "apps/tauedge")
else
    includes("libs/tau_tun", "libs/tau_tide/tau_proxy", "libs/tau_tide/tau_vpn",
             "libs/tau_port", "libs/tau_wave", "edge", "apps/tauedge", "apps/libtauedge")
end
