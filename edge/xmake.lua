-- tauedge_core: tauEDGE-only logic (config, routing, virtual networks, gateway, accounting, backend).
-- Only this layer may use glaze. Module dependency direction: config -> core -> shared libraries + PACE.
target("tauedge_core")
    set_kind("static")
    add_files("core/*.cpp", "config/*.cpp")
    add_files("core/outbound/*.cpp")
    add_files("core/inbound/*.cpp") -- local proxy inbounds: socks, http, mixed
    add_files("core/tun/*.cpp") -- TUN inbound engine: tau_tun driven by PACE
    add_files("route/*.cpp") -- routing rules, the router (session_handler), sniffing and the DNS client
    add_files("node/*.cpp") -- a running node assembled from edge_config (TUN client)
    -- Headers are included as <edge/<module>/<file>.hpp>.
    add_includedirs("$(projectdir)", {public = true})
    add_deps("tau_proxy", "tau_vpn", {public = true})
    -- The TUN engine; the direct outbound binds sockets to the egress interface with it.
    add_deps("tau_tun", {public = true})
    add_packages("pace", "glaze", {public = true})
target_end()

if has_config("tests") then
    target("tauedge_core_tests")
        set_kind("binary")
        set_default(false)
        add_files("tests/*.cpp")
        add_deps("tauedge_core")
        add_packages("doctest")
        -- MSVC needs the real <ostream> for doctest to print std::string_view values.
        add_defines("DOCTEST_CONFIG_USE_STD_HEADERS")
        -- Forward slashes: a Windows path would turn "\a" and friends into escape sequences.
        add_defines("TAUEDGE_TEST_DATA=\"" .. (path.join(os.projectdir(), "edge", "tests", "data"):gsub("\\", "/")) .. "\"")
        add_tests("default")
    target_end()
end

-- TUN inbound engine throughput (see bench/tun_bench.cpp): device mode needs root/administrator; `memory` does not.
target("tauedge_tun_bench")
    set_kind("binary")
    set_default(false)
    add_files("bench/tun_bench.cpp")
    add_deps("tauedge_core")
target_end()
