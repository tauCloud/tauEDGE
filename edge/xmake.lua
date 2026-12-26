target("tauedge_core")
    set_kind("headeronly")
    add_deps("tau_runtime", {public = true})
target_end()

if has_config("tests") then
    target("tauedge_core_tests")
        set_kind("binary")
        set_default(false)
        if has_config("gateway_only") then
            add_files("tests/backend_*tests.cpp", "tests/account_session_tests.cpp", "tests/management_config_tests.cpp")
            add_files("tests/gateway_generation_tests.cpp", "tests/config_publishing_tests.cpp", "tests/config_service_tests.cpp", "tests/config_upstream_tests.cpp")
            add_files("tests/main.cpp", "tests/relay_tests.cpp", "tests/gateway_profile_tests.cpp", "tests/node_status_tests.cpp",
                      "tests/gateway_tests.cpp", "tests/listener_restart_tests.cpp", "tests/gateway_capacity_tests.cpp", "tests/session_tracking_tests.cpp", "tests/rate_limit_tests.cpp",
                      "tests/reverse_proxy_tests.cpp", "tests/tls_passthrough_tests.cpp", "tests/publishing_reload_tests.cpp")
        else
            add_files("tests/*.cpp")
            add_includedirs("../deps/src/tau_tide/tau_proxy/tests")
            add_includedirs("..")
            remove_files("tests/backend_policy_tests.cpp", "tests/config_tunnel_tests.cpp", "tests/tunnel_*tests.cpp", "tests/xtcp_tests.cpp",
                         "tests/site_directory_tests.cpp", "tests/gateway*tests.cpp", "tests/config_publishing_tests.cpp",
                         "tests/config_service_tests.cpp", "tests/config_upstream_tests.cpp", "tests/reverse_proxy_tests.cpp",
                         "tests/publishing_reload_tests.cpp", "tests/tls_passthrough_tests.cpp", "tests/listener_restart_tests.cpp",
                         "tests/node_status_tests.cpp", "tests/management_config_tests.cpp")
        end
        add_deps("tau_runtime")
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
        add_deps("tau_runtime")
    target_end()
end
