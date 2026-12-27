target("tauedge")
    set_kind("binary")
    add_files("*.cpp")
    add_deps("tau_node_cli")
    add_tests("version", {runargs = "--version", plain = true, pass_outputs = "tauedge 0.1.0-alpha.5\n"})
    local examples = {"gateway", "gateway-pool", "gateway-web", "gateway-site", "gateway-tunnel", "gateway-tunnel-udp", "site-and-gateway"}
    if has_config("tide") then
        table.insert(examples, "gateway-anytls")
        table.insert(examples, "gateway-hysteria2")
        table.insert(examples, "gateway-vless")
    end
    for _, example in ipairs(examples) do
        add_tests("check_" .. example:gsub("-", "_"), {runargs = {"check", "-c", path.join(os.projectdir(), "examples", example .. ".toml")}})
    end
target_end()
