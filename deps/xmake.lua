-- This host-only build stages immutable sources before the target toolchain is configured.
set_project("tau-components")
set_xmakever("3.0.0")
local checkout = os.getenv("TAUCLOUD_LOCAL")
if checkout then
    add_repositories("tau-local " .. path.join(checkout, "tauRepo"))
else
    add_repositories("tau-repo https://github.com/tauCloud/tauRepo.git")
end
local locks = os.files(path.join(os.scriptdir(), "*.lock"))
if #locks ~= 1 then
    target("missing-lock")
        set_kind("phony")
        on_load(function () raise("Expected exactly one tauCloud package lock") end)
    target_end()
    return
end
local revision = path.basename(locks[1])
add_requires("taufin " .. revision, {configs = {source_only = true}})
add_requires("tautide " .. revision, "tauwave " .. revision)
option("components", {default = "gateway", values = {"gateway", "all"}, showmenu = true,
                      description = "Stage the gateway or all optional services and SDKs"})
if get_config("components") == "all" then
    add_requires("tauport " .. revision)
end

target("components")
    set_kind("phony")
    -- Staging reads package directories without linking any of their libraries.
    on_build(function()
        import("core.project.project")
        local root = path.join(os.projectdir(), "src")
        local stage = path.join(os.projectdir(), "stage")
        import("core.project.config")
        local profile = config.get("components")
        local modules = {tauFIN = "tau_tun", tauTIDE = "tau_tide", tauWAVE = "tau_wave"}
        if profile == "all" then modules.tauPORT = "tau_port" end
        local version = tostring(project.required_package("taufin"):version())
        assert(os.isfile(path.join(os.projectdir(), version .. ".lock")),
               "Package lock changed. Refresh with xmake f -c -P deps -y")
        if os.isfile(path.join(root, ".generated")) and os.isfile(path.join(root, version .. ".ready"))
            and os.isfile(path.join(root, "PROFILE")) and io.readfile(path.join(root, "PROFILE")) == profile
            and os.isfile(path.join(root, "VERSION")) and io.readfile(path.join(root, "VERSION")) == version then
            for _, name in pairs(modules) do
                assert(os.isfile(path.join(root, name, "xmake.lua")) and os.isfile(path.join(root, name, "LICENSE")), "incomplete component cache: " .. name)
            end
            return
        end
        if os.isdir(stage) then
            assert(os.isfile(path.join(stage, ".generated")), "unmanaged staging directory")
            os.rm(stage)
        end
        os.mkdir(stage)
        io.writefile(path.join(stage, ".generated"), version)
        -- Keep source releases of the default gateway free of device, stack, tunnel,
        -- proxy and VPN implementations. Include the original license and build metadata.
        local gateway = {
            tauFIN = {"net", "include/tau/net", "include/tau/tun/address.hpp", "include/tau/tun/device.hpp",
                      "include/tau/tun/route.hpp", "src/address.cpp", "src/prefix.cpp", "src/prefix_mask.hpp",
                      "src/route*.cpp", "src/route_impl.hpp", "src/windows_ip_helper.hpp", "src/device_impl.hpp", "src/bsd_route.hpp", "src/netlink_linux.hpp"},
            tauTIDE = {"tau_transfer", "LICENSING.md", "PORT-LINKING-LICENSE.md"},
            tauWAVE = {"LICENSING.md", "app/main.cpp", "app/command.hpp", "runtime/xmake.lua",
                       "runtime/edge/backend", "runtime/edge/route", "runtime/edge/config/*.hpp",
                       "runtime/edge/config/detail", "runtime/edge/core/*.hpp", "runtime/edge/core/*.cpp",
                       "runtime/edge/core/detail", "runtime/edge/core/inbound/tcp_inbound.*"}
        }
        for _, module in ipairs({"config/config", "config/inbound", "config/diff", "config/ikev2", "config/reload",
                                 "config/routing", "config/sources", "node/build", "node/control", "node/credentials",
                                 "node/listeners", "node/management", "node/node", "node/pipeline",
                                 "core/outbound/block", "core/outbound/direct", "core/outbound/registry",
                                 "core/outbound/selector", "core/outbound/urltest", "core/outbound/proxy_io",
                                 "core/outbound/tls", "core/outbound/vpn"}) do
            table.insert(gateway.tauWAVE, "runtime/edge/" .. module .. ".*")
        end
        for component, name in pairs(modules) do
            local pkg = project.required_package(component:lower())
            assert(tostring(pkg:version()) == version)
            local src = path.join(pkg:installdir(), "share", component)
            assert(os.isfile(path.join(src, "LICENSE")))
            assert(os.isfile(path.join(src, "xmake.lua")))
            local dest = path.join(stage, name)
            if profile == "all" then
                os.cp(src, dest)
            else
                local files = gateway[component]
                for _, file in ipairs({"xmake.lua", "LICENSE", "RELEASE_NOTES.md", "README.md"}) do
                    table.insert(files, file)
                end
                for _, file in ipairs(files) do
                    local parent = path.directory(path.join(dest, file))
                    os.mkdir(parent)
                    os.cp(path.join(src, file), parent)
                end
            end
        end
        io.writefile(path.join(stage, "PROFILE"), profile)
        io.writefile(path.join(stage, "VERSION"), version)
        io.writefile(path.join(stage, version .. ".ready"), version)
        local previous = path.join(os.projectdir(), "previous")
        if os.isdir(root) then
            assert(os.isfile(path.join(root, ".generated")), "unmanaged component directory")
            if os.isdir(previous) then
                assert(os.isfile(path.join(previous, ".generated")), "unmanaged previous directory")
                os.rm(previous)
            end
            os.mv(root, previous)
        end
        os.mv(stage, root)
    end)
target_end()
