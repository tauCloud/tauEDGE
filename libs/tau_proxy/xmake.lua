-- tau_proxy: encrypted proxy protocols, shell transports, multiplexing, REALITY/uTLS and frp.
-- Uses the shared tauTransfer contracts. No dependency on edge.
-- Each protocol lives in its own directory: src/<protocol>/, include/tau/proxy/<protocol>/, tests/<protocol>/.
target("tau_proxy")
    set_kind("static")
    add_files("src/**.cpp")
    add_includedirs("include", {public = true})
    add_headerfiles("include/(tau/proxy/**.hpp)")
    add_deps("tau_transfer_core", {public = true})
target_end()

if has_config("tests") then
    target("tau_proxy_tests")
        set_kind("binary")
        set_default(false)
        add_files("tests/**.cpp")
        add_includedirs("tests")
        add_includedirs("src")
        add_deps("tau_proxy")
        add_packages("doctest")
        -- MSVC needs the real <ostream> for doctest to print std::string_view values.
        add_defines("DOCTEST_CONFIG_USE_STD_HEADERS")
        add_tests("default")
    target_end()
end

-- One libFuzzer binary per protocol family over the parsers that face the Internet (clang; `--fuzz=y`).
if has_config("fuzz") then
    for _, name in ipairs({"anytls", "hysteria2", "vless"}) do
        target("tau_proxy_fuzz_" .. name)
            set_kind("binary")
            set_default(false)
            add_files("fuzz/" .. name .. "_fuzzer.cpp")
            add_includedirs("src")
            add_deps("tau_proxy")
            add_cxflags("-fsanitize=fuzzer,address,undefined", "-fno-omit-frame-pointer", {force = true})
            add_ldflags("-fsanitize=fuzzer,address,undefined", {force = true})
        target_end()
    end
end
