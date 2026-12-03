-- tauedge_core: tauEDGE-only logic (config, routing, virtual networks, gateway, accounting, backend).
-- Only this layer may use glaze. Module dependency direction: config -> core -> shared libraries + PACE.
target("tauedge_core")
    set_kind("static")
    add_files("core/*.cpp", "config/*.cpp")
    -- Headers are included as <edge/<module>/<file>.hpp>.
    add_includedirs("$(projectdir)", {public = true})
    add_deps("tau_proxy", "tau_vpn", {public = true})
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
        add_defines("TAUEDGE_TEST_DATA=\"$(projectdir)/edge/tests/data\"")
        add_tests("default")
    target_end()
end
