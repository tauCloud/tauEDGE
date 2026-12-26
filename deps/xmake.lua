-- This host-only build stages immutable sources before the target toolchain is configured.
set_project("tau-components")
set_xmakever("3.0.0")
add_repositories("tau-repo https://github.com/tauCloud/tauRepo.git")
local locks = os.files(path.join(os.scriptdir(), "*.lock"))
if #locks ~= 1 then raise("Expected exactly one tauCloud package lock") end
local revision = path.basename(locks[1])
add_requires("taufin " .. revision, {configs = {source_only = true}})
for _, name in ipairs({"tautide", "tauport", "tauwave"}) do
    add_requires(name .. " " .. revision)
end

target("components")
    set_kind("phony")
    -- Staging reads package directories without linking any of their libraries.
    on_build(function()
        import("core.project.project")
        local root = path.join(os.projectdir(), "src")
        local stage = path.join(os.projectdir(), "stage")
        local modules = {tauFIN = "tau_tun", tauTIDE = "tau_tide", tauPORT = "tau_port", tauWAVE = "tau_wave"}
        local version = tostring(project.required_package("taufin"):version())
        assert(os.isfile(path.join(os.projectdir(), version .. ".lock")),
               "Package lock changed. Refresh with xmake f -c -P deps -y")
        if os.isfile(path.join(root, ".generated")) and os.isfile(path.join(root, version .. ".ready"))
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
            assert(tostring(pkg:version()) == version)
            local src = path.join(pkg:installdir(), "share", component)
            assert(os.isfile(path.join(src, "LICENSE")))
            assert(os.isfile(path.join(src, "xmake.lua")))
            os.cp(src, path.join(stage, name))
        end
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
