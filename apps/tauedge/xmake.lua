target("tauedge")
    set_kind("binary")
    add_files("*.cpp")
    add_deps("tauedge_core")
    add_tests("version", {runargs = "--version", plain = true, pass_outputs = "tauedge 0.1.0-alpha.1\n"})
    local examples = {"gateway", "gateway-pool", "gateway-web", "gateway-site"}
    if not has_config("gateway_only") then
        for _, name in ipairs({"tauedge", "client-tun", "client-proxy", "proxy-access", "account-routing", "vpn-upstreams", "site-and-gateway", "server-anytls", "server-vless-reality",
                              "server-hysteria2", "client-anytls", "client-vless", "client-hysteria2",
                              "tunnel-server", "tunnel-client", "tunnel-udp-server", "tunnel-udp-client",
                              "frp-server", "frp-client", "ikev2"}) do
            table.insert(examples, name)
        end
        add_tests("generate_reality_keypair", {runargs = {"generate", "reality-keypair"}})
        add_tests("generate_uuid", {runargs = {"generate", "uuid"}})
        add_tests("generate_wireguard_keypair", {runargs = {"generate", "wireguard-keypair"}})
    end
    for _, example in ipairs(examples) do
        add_tests("check_" .. example:gsub("-", "_"), {runargs = {"check", "-c", path.join(os.projectdir(), "examples", example .. ".toml")}})
    end
target_end()
