-- Public transfer contracts are usable without linking the protocol servers.
target("tau_transfer_core")
    set_kind("headeronly")
    add_includedirs("include", {public = true})
    add_headerfiles("include/(tau/transfer/**.hpp)")
    add_packages("pace", {public = true})
target_end()

if not has_config("gateway_only") then
    target("tau_transfer")
        set_kind("headeronly")
        add_deps("tau_transfer_core", "tau_proxy", "tau_vpn", {public = true})
    target_end()
end
