target("tauedge")
    set_kind("binary")
    add_files("*.cpp")
    add_deps("tauedge_core")
    add_tests("version", {runargs = "--version", pass_outputs = "tauedge 0.1.0\n"})
    for _, example in ipairs({"tauedge", "client-tun", "client-proxy", "server-anytls", "server-vless-reality",
                              "server-hysteria2", "client-anytls", "client-vless", "client-hysteria2"}) do
        add_tests("check_" .. example:gsub("-", "_"), {runargs = {"check", "-c", path.join(os.projectdir(), "examples", example .. ".toml")}})
    end
    add_tests("generate_reality_keypair", {runargs = {"generate", "reality-keypair"}})
    add_tests("generate_uuid", {runargs = {"generate", "uuid"}})
target_end()
