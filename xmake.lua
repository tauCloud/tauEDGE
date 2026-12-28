-- tauEDGE: standalone edge gateway with explicitly enabled integration builds.
-- Layout: deps/src/ pins upstream tauCloud components with their own licenses;
-- edge/ holds tauEDGE-only logic (tauedge_core); apps/ holds the executables.
set_project("tauedge")
local edge_version = "0.1.0-alpha.5"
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

-- The mobile client SDK consumes the WAVE runtime under its existing C ABI.
-- It has no gateway or tunnel targets. The desktop CLI is always a gateway.
option("gateway", {default = true, showmenu = true, description = "Build the gateway CLI, disable for the WAVE client SDK"})
option("gateway_only")
    set_default(true)
    add_deps("gateway")
    after_check(function (opt)
        opt:enable(opt:dep("gateway"):enabled())
    end)
option_end()
local gateway_only = get_config("gateway") ~= false
option("tide", {default = false, showmenu = true, description = "Enable TIDE clients (AnyTLS, VLESS and Hysteria 2)"})
local with_tide = gateway_only and has_config("tide")
option("tests", {default = true, showmenu = true, description = "Build unit tests"})
option("fuzz", {default = false, showmenu = true, description = "Build the libFuzzer targets (clang)"})

-- PACE's package recipe lives in tauCloud/tauRepo. For a local checkout set
-- PACE_PACKAGE_SOURCEDIR=/path/to/PACE before `xmake f`.
local checkout = os.getenv("TAUCLOUD_LOCAL")
local registry = checkout and path.join(checkout, "tauRepo") or os.getenv("TAUCLOUD_REGISTRY")
add_repositories(registry and ("tau-local " .. registry)
                          or "tau-repo https://github.com/tauCloud/tauRepo.git")
add_requires("pace 1.3.10", {configs = {
    -- Optimize across QUIC transport and runtime boundaries on desktop macOS.
    lto = is_plat("macosx") and is_mode("release") or nil,
    cxxstandard = "cxx23", -- Match set_languages above. The PACE package defaults to cxx20.
    runtimes = is_plat("windows") and "MD" or nil, -- see set_runtimes above
    tls = true, crypto = "openssl", certificate_compression = "brotli",
    quic = true,
    http2 = true, http3 = true, websocket = true,
    dns = true, proxy = true, p2p = not gateway_only,
}})
-- Keep release archives independent of a build machine's Homebrew prefix.
add_requireconfs("pace.brotli", {system = false, override = true, configs = {shared = false}})
add_requires("glaze v9.1.0")
if not gateway_only then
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

local function missing_components(message)
    target("missing-components")
        set_kind("phony")
        on_load(function () raise(message) end)
    target_end()
end

if get_config("gateway") == nil then
    return
end
if with_tide or not gateway_only then
    local root = os.projectdir()
    local lock = path.join(root, "deps/components.lock")
    local staged = path.join(root, "deps/src")
    if not os.isfile(lock) or not os.isfile(path.join(staged, hash.sha256(lock) .. ".all.ready")) then
        return missing_components("Optional components require: xmake f -c -P deps --components=all -y && xmake build -P deps -y")
    end
end
if gateway_only then
    add_defines("TAUEDGE_GATEWAY_ONLY")
    if with_tide then
        -- Do not bring in the protocol servers or VPN adapters for outgoing transports.
        add_defines("TAU_GATEWAY_TIDE")
        target("tau_gateway_tide")
            set_kind("static")
            local proxy = "deps/src/tau_tide/tau_proxy/"
            add_files(proxy .. "src/address.cpp", proxy .. "src/anytls/*.cpp")
            add_files(proxy .. "src/uuid.cpp")
            for _, unit in ipairs({"client", "protocol", "mux", "vision", "vision_codec", "tls"}) do
                add_files(proxy .. "src/vless/" .. unit .. ".cpp")
            end
            add_files(proxy .. "src/reality/client.cpp", proxy .. "src/reality/crypto.cpp")
            add_files(proxy .. "src/hysteria2/*.cpp")
            remove_files(proxy .. "src/anytls/server.cpp", proxy .. "src/hysteria2/server.cpp",
                         proxy .. "src/hysteria2/realm.cpp")
            add_includedirs(proxy .. "include", {public = true})
            add_deps("tau_endpoint", "tau_transfer_core", {public = true})
        target_end()
    end
    includes("gateway")
else
    includes("deps/src/tau_tide/tau_transfer", "deps/src/tau_tun", "deps/src/tau_tide/tau_proxy",
             "deps/src/tau_tide/tau_vpn", "deps/src/tau_wave", "deps/src/tau_wave/runtime")
end
includes("edge")
if gateway_only then
    includes("apps/tauedge")
else
    includes("apps/libtauedge")
end
