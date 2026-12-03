-- tau_tun: TUN devices and a userspace IPv4/IPv6/ICMP/UDP/TCP stack.
-- No dependency on PACE or any other library: the stack is sans-I/O (packets and time in, packets and
-- events out) and the device layer hands out native descriptors for the caller's event loop.
target("tau_tun")
    set_kind("static")
    add_files("src/*.cpp")
    add_includedirs("include", {public = true})
    add_headerfiles("include/(tau/tun/**.hpp)")
target_end()

if has_config("tests") then
    target("tau_tun_tests")
        set_kind("binary")
        set_default(false)
        add_files("tests/*.cpp")
        add_deps("tau_tun")
        add_packages("doctest")
        add_tests("default")
    target_end()
end
