-- tau_tun: TUN devices and a userspace IPv4/IPv6/ICMP/UDP/TCP stack.
-- No dependency on PACE or any other library: the stack is sans-I/O (packets and time in, packets and
-- events out) and the device layer hands out native descriptors for the caller's event loop.
-- Builds inside tauEDGE or on its own: `xmake f -P libs/tau_tun -y && xmake -P libs/tau_tun`.
if os.scriptdir() == os.projectdir() then
    set_project("tau_tun")
    set_version("0.1.0")
    set_xmakever("3.0.0")
    add_rules("mode.debug", "mode.release", "mode.releasedbg")
    set_languages("cxx23")
    set_warnings("allextra")
    set_encodings("utf-8")
    option("tests", {default = true, showmenu = true, description = "Build unit tests"})
    option("fuzz", {default = false, showmenu = true, description = "Build the libFuzzer target (clang)"})
    if has_config("tests") then
        add_requires("doctest")
    end
end
target("tau_tun")
    set_kind("static")
    add_files("src/*.cpp")
    add_includedirs("include", {public = true})
    add_headerfiles("include/(tau/tun/**.hpp)")
    if is_plat("windows", "mingw") then
        add_syslinks("iphlpapi", "advapi32", "ws2_32", {public = true})
        add_defines("_WIN32_WINNT=0x0A00")
    elseif is_plat("macosx") then
        add_frameworks("SystemConfiguration", "CoreFoundation", {public = true})
    end
target_end()

if has_config("tests") then
    target("tau_tun_tests")
        set_kind("binary")
        set_default(false)
        add_files("tests/*.cpp")
        add_deps("tau_tun")
        add_packages("doctest")
        add_includedirs("src", "fuzz") -- internal headers tested directly, and the fuzz target body
        -- MSVC needs the real <ostream> for doctest to print std::string_view values.
        add_defines("DOCTEST_CONFIG_USE_STD_HEADERS")
        if is_plat("windows", "mingw") then
            add_syslinks("ws2_32")
        end
        add_tests("default")
    target_end()
end

if has_config("fuzz") then
    target("tau_tun_fuzz")
        set_kind("binary")
        set_default(false)
        add_files("fuzz/packet_fuzzer.cpp")
        add_includedirs("src", "fuzz")
        add_deps("tau_tun")
        add_cxflags("-fsanitize=fuzzer,address,undefined", "-fno-omit-frame-pointer", {force = true})
        add_ldflags("-fsanitize=fuzzer,address,undefined", {force = true})
    target_end()
end

target("tau_tun_bench")
    set_kind("binary")
    set_default(false)
    add_files("bench/throughput.cpp")
    add_deps("tau_tun")
target_end()

-- Kernel TCP through a real device; needs root/administrator (see bench/device_throughput.cpp).
target("tau_tun_device_bench")
    set_kind("binary")
    set_default(false)
    add_files("bench/device_throughput.cpp")
    add_deps("tau_tun")
target_end()
