-- tau_vpn: IP packet tunnels (WireGuard, IKEv2/IPsec).
-- Depends only on PACE; no other tau_* library and no tauEDGE code.
target("tau_vpn")
    set_kind("static")
    add_files("src/*.cpp")
    add_includedirs("include", {public = true})
    add_headerfiles("include/(tau/vpn/**.hpp)")
    add_packages("pace", {public = true}) -- pace::crypto for the handshakes (TabNahida/PACE#40)
target_end()

if has_config("tests") then
    target("tau_vpn_tests")
        set_kind("binary")
        set_default(false)
        add_files("tests/*.cpp")
        add_deps("tau_vpn")
        add_packages("doctest")
        add_tests("default")
    target_end()
end
