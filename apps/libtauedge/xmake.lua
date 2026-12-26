-- libtauedge: the C API of a node (include/tauedge.h) for mobile apps and embedding (docs/PLAN.md §3.2).
-- - libtauedge.a everywhere; on Apple platforms also libtauedge_bundle.a with every static dependency merged in.
-- - On Android also libtauedge.so with the JNI shim of platform/android, for System.loadLibrary("tauedge"). It
--   exports only the C API and the JNI functions.
target("libtauedge")
    set_kind("static")
    set_basename("tauedge")
    if is_plat("windows") and is_mode("debug", "releasedbg") then
        -- MSVC otherwise writes the same tauedge.pdb for tauedge.lib and tauedge.exe.
        -- Keep the library's debug info in its objects and leave the PDB to the CLI.
        set_symbols("debug", "embed")
    end
    add_files("src/*.cpp")
    add_includedirs("include", {public = true})
    add_headerfiles("include/tauedge.h")
    add_deps("tau_runtime", "tau_tun")
    if is_plat("iphoneos", "macosx") then
        -- libtauedge_bundle.a: this archive plus every static dependency (tauedge_core, the tau_* libraries, PACE,
        -- OpenSSL's libssl and libcrypto, brotli), so an iOS Network Extension links one archive. Plain libtool, because
        -- xmake's build.merge_archive policy drops the shared tau_tun from other targets' link lines.
        after_build(function (target)
            local archives = {target:targetfile()}
            local seen = {}
            local function add(file)
                if file:endswith(".a") and not seen[file] then
                    seen[file] = true
                    table.insert(archives, file)
                end
            end
            for _, dep in ipairs(target:orderdeps()) do
                if dep:is_static() then
                    add(dep:targetfile())
                end
                for _, pkg in ipairs(dep:orderpkgs()) do
                    for _, file in ipairs(table.wrap(pkg:get("libfiles"))) do
                        add(file)
                    end
                end
            end
            local bundle = path.join(target:targetdir(), "libtauedge_bundle.a")
            os.vrunv("xcrun", table.join({"libtool", "-static", "-no_warning_for_no_symbols", "-o", bundle}, archives))
        end)
    end
target_end()

if is_plat("android") then
    target("libtauedge_shared")
        set_kind("shared")
        set_basename("tauedge")
        -- The C API is compiled in directly (not through libtauedge.a) so the linker keeps every function, and the
        -- static dependencies' symbols stay local.
        add_files("src/*.cpp", path.join(os.projectdir(), "platform", "android", "jni", "*.c"))
        add_includedirs("include")
        add_deps("tau_runtime", "tau_tun")
        add_cxflags("-fvisibility=hidden")
        add_shflags("-Wl,--exclude-libs,ALL", "-Wl,--gc-sections", {force = true})
    target_end()
end

if has_config("tests") and not is_plat("android", "iphoneos") then
    -- Plain C on purpose: proves tauedge.h is C and the archive links into a C program.
    target("libtauedge_tests")
        set_kind("binary")
        set_default(false)
        set_languages("c11", "cxx23")
        add_files("tests/*.c")
        add_deps("libtauedge")
        add_tests("default")
    target_end()
end
