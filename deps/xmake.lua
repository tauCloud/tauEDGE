-- This host-only build stages immutable sources before the target toolchain is configured.
set_project("tau-components")
set_xmakever("3.0.0")
local checkout = os.getenv("TAUCLOUD_LOCAL")
local registry = checkout and path.join(checkout, "tauRepo") or os.getenv("TAUCLOUD_REGISTRY")
add_repositories(registry and ("tau-local " .. registry)
                          or "tau-repo https://github.com/tauCloud/tauRepo.git")
option("components", {default = "gateway", values = {"gateway", "all"}, showmenu = true,
                      description = "Stage the gateway or all optional services and SDKs"})
if get_config("components") == "all" then
    add_requires("taufin d70aa094fdcb4401d7f848c3ceaffc6a7a54f060", {configs = {source_only = true}})
    add_requires("tautide 6cacdb3b6c6e45e1e3a1002f4406889ad12cf0e2")
    add_requires("tauport c14801856b959df7aea04576836730e7a4d12f8b")
    add_requires("tauwave 29e0ce29e36ce403bfcdebe883198650086dc720")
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
        local modules = {}
        if profile == "all" then
            modules = {tauFIN = "tau_tun", tauTIDE = "tau_tide", tauWAVE = "tau_wave", tauPORT = "tau_port"}
        end
        import("core.base.json")
        local lock = path.join(os.projectdir(), "components.lock")
        local version = hash.sha256(lock)
        local pinned = json.loadfile(lock).components
        for component, name in pairs(modules) do
            local pkg = project.required_package(component:lower())
            local pin = pinned[name]
            assert(pin.repo == component and #pin.revision == 40 and pin.revision:match("^[0-9a-f]+$")
                and pkg:requirestr() == component:lower() .. " " .. pin.revision, "inconsistent Git pin: " .. component)
        end
        if os.isfile(path.join(root, ".generated")) and os.isfile(path.join(root, version .. "." .. profile .. ".ready"))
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
        for component, name in pairs(modules) do
            local pkg = project.required_package(component:lower())
            local src = path.join(pkg:installdir(), "share", component)
            assert(os.isfile(path.join(src, "LICENSE")))
            assert(os.isfile(path.join(src, "xmake.lua")))
            local dest = path.join(stage, name)
            os.cp(src, dest)
        end
        io.writefile(path.join(stage, "PROFILE"), profile)
        io.writefile(path.join(stage, "VERSION"), version)
        io.writefile(path.join(stage, version .. "." .. profile .. ".ready"), version)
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
