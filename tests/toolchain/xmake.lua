-- Toolchain probe: checks that a platform's compiler and standard library handle the C++23 features
-- and the glaze TOML reader/writer tauEDGE relies on, without building PACE.
-- Usage: cd tests/toolchain && xmake f -p <plat> [--ndk=...] -y && xmake -y
set_project("tauedge_toolchain_probe")
add_rules("mode.release")
set_languages("cxx23")
add_requires("glaze v9.1.0")

target("toolchain_probe")
    set_kind("binary")
    add_files("probe.cpp")
    add_packages("glaze")
    if is_plat("windows") then
        add_cxxflags("/Zc:preprocessor", "/permissive-", "/Zc:lambda", "/Zc:__cplusplus")
    end
target_end()
