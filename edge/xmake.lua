-- tauedge_core: the internal node runtime, routing, configuration and services.
-- The node composes services and routing. Only edge may use glaze.
target("tauedge_core")
    set_kind("static")
    add_files("core/*.cpp", "config/*.cpp", "backend/*.cpp")
    if has_config("gateway_only") then
        remove_files("config/protocols.cpp")
        add_files("core/inbound/tcp_inbound.cpp")
        add_files("core/outbound/block.cpp", "core/outbound/direct.cpp", "core/outbound/registry.cpp",
                  "core/outbound/selector.cpp", "core/outbound/urltest.cpp", "core/outbound/proxy_io.cpp",
                  "core/outbound/tls.cpp", "core/outbound/vpn.cpp")
        add_files("node/build.cpp", "node/control.cpp", "node/credentials.cpp", "node/listeners.cpp", "node/management.cpp", "node/node.cpp", "node/pipeline.cpp")
        add_deps("tauedge_addresses", "tau_transfer_core", {public = true})
    else
        add_files("core/outbound/*.cpp", "core/inbound/*.cpp", "core/tun/*.cpp", "node/*.cpp",
                  "services/tunnel/*.cpp", "services/vpn/*.cpp", "services/vnet/*.cpp")
        add_deps("tau_transfer", "tau_tun", "tau_port_frp", "tau_wave_vnet", "tau_wave_peer", {public = true})
    end
    add_files("route/*.cpp") -- routing rules, the router (session_handler), sniffing and the DNS client
    add_files("services/gateway/*.cpp")
    -- Headers are included as <edge/<module>/<file>.hpp>.
    add_includedirs("$(projectdir)", {public = true})
    add_packages("pace", "glaze", {public = true})
target_end()

if has_config("tests") then
    target("tauedge_core_tests")
        set_kind("binary")
        set_default(false)
        if has_config("gateway_only") then
            add_files("tests/backend_*tests.cpp", "tests/account_session_tests.cpp", "tests/management_config_tests.cpp")
            add_files("tests/main.cpp", "tests/relay_tests.cpp", "tests/gateway_profile_tests.cpp", "tests/node_status_tests.cpp",
                      "tests/gateway_tests.cpp", "tests/listener_restart_tests.cpp", "tests/gateway_capacity_tests.cpp", "tests/session_tracking_tests.cpp", "tests/rate_limit_tests.cpp",
                      "tests/reverse_proxy_tests.cpp", "tests/tls_passthrough_tests.cpp", "tests/publishing_reload_tests.cpp")
        else
            add_files("tests/*.cpp")
            add_includedirs("../libs/tau_tide/tau_proxy/tests")
        end
        add_deps("tauedge_core")
        add_packages("doctest")
        -- MSVC needs the real <ostream> for doctest to print std::string_view values.
        add_defines("DOCTEST_CONFIG_USE_STD_HEADERS")
        -- Forward slashes: a Windows path would turn "\a" and friends into escape sequences.
        add_defines("TAUEDGE_TEST_DATA=\"" .. (path.join(os.projectdir(), "edge", "tests", "data"):gsub("\\", "/")) .. "\"")
        add_tests("default")
    target_end()
end

if not has_config("gateway_only") then
    -- TUN inbound engine throughput (see bench/tun_bench.cpp): device mode needs root/administrator; `memory` does not.
    target("tauedge_tun_bench")
        set_kind("binary")
        set_default(false)
        add_files("bench/tun_bench.cpp")
        add_deps("tauedge_core")
    target_end()
end
