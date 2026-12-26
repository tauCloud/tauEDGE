-- tauEDGE: edge networking core (proxy protocols, account virtual networks, egress gateway).
-- Layout: deps/src/ pins upstream tauCloud components with their own licenses;
-- edge/ holds tauEDGE-only logic (tauedge_core); apps/ holds the executables.
set_project("tauedge")
local edge_version = "0.1.0-alpha.3"
set_version(edge_version)
add_defines('TAU_HOST_VERSION="' .. edge_version .. '"')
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
option("gateway", {default = true})
option("tunnels", {default = "default", values = {"default", "enabled", "disabled"}, showmenu = true, description = "Embed tauPORT"})
local port = get_config("tunnels") or "default"
local with_port = port == "enabled" or port == true or (port == "default" and not has_config("gateway_only"))
option("tests", {default = true, showmenu = true, description = "Build unit tests"})
option("fuzz", {default = false, showmenu = true, description = "Build the libFuzzer targets (clang)"})

-- PACE's package recipe lives in tauCloud/tauRepo. For a local checkout set
-- PACE_PACKAGE_SOURCEDIR=/path/to/PACE before `xmake f`.
add_repositories("tau-repo https://github.com/tauCloud/tauRepo.git")
add_requires("pace 1.3.4", {configs = {
    -- Optimize across QUIC transport and runtime boundaries on desktop macOS.
    lto = is_plat("macosx") and is_mode("release") or nil,
    cxxstandard = "cxx23", -- Match set_languages above. The PACE package defaults to cxx20.
    runtimes = is_plat("windows") and "MD" or nil, -- see set_runtimes above
    tls = true, crypto = "openssl", certificate_compression = "brotli",
    quic = true,
    http2 = true, http3 = true, websocket = true,
    dns = true, proxy = true, p2p = with_port or not has_config("gateway_only"),
}})
-- Keep release archives independent of a build machine's Homebrew prefix.
add_requireconfs("pace.brotli", {system = false, override = true, configs = {shared = false}})
add_requires("glaze v9.1.0")
if not has_config("gateway_only") then
    -- The EAP-TLS exporter needs PACE's exact OpenSSL headers and library.
    -- A second top-level require races the private dependency on clean installs.
    local ssl = {override = true, private = false}
    if is_plat("iphoneos") and get_config("target_minver") then
        -- OpenSSL's Configure can default to the installed SDK version. Include the
        -- deployment target in its package key as well as its compile flags.
        local flag = get_config("appledev") == "simulator" and "-mios-simulator-version-min=" or "-miphoneos-version-min="
        local deployment = flag .. get_config("target_minver")
        ssl.configs = {cxflags = deployment, asflags = deployment}
        add_requireconfs("pace.ngtcp2.openssl3", {override = true, configs = ssl.configs})
    end
    add_requireconfs("pace.openssl3", ssl)
    -- PACE also exports crypto itself. GNU ld needs its static archive after libssl.
    add_linkorders("tau_runtime", "pace_runtime", "ssl", "crypto")
end
if has_config("tests") then
    add_requires("doctest")
end

local root = os.projectdir()
local locks = os.files(path.join(root, "deps/*.lock"))
if #locks ~= 1 or not os.isfile(path.join(root, "deps/src", path.basename(locks[1]) .. ".ready")) then
    raise("Missing or stale component packages. Run xmake f -c -P deps -y and xmake build -P deps first.")
end
add_includedirs("deps/src/tau_port/include")
includes("deps/src/tau_tide/tau_transfer")
if has_config("gateway_only") then
    add_defines("TAUEDGE_GATEWAY_ONLY")
    includes("deps/src/tau_tun/net")
else
    includes("deps/src/tau_tun", "deps/src/tau_tide/tau_proxy", "deps/src/tau_tide/tau_vpn", "deps/src/tau_wave")
end
if with_port then
    includes("deps/src/tau_port")
end
includes("deps/src/tau_wave/runtime", "edge", "apps/tauedge")
if not has_config("gateway_only") then
    includes("apps/libtauedge")
end
