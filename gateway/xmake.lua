-- The default profile is built entirely from this checkout.
includes("network/net/endpoint.lua")
target("tau_transfer_core")
    set_kind("headeronly")
    add_includedirs("contracts/include", {public = true})
    add_packages("pace", {public = true})
target_end()
target("tau_runtime")
    set_kind("static")
    add_files("runtime/edge/core/*.cpp", "runtime/edge/core/inbound/*.cpp", "runtime/edge/core/outbound/*.cpp")
    add_files("runtime/edge/config/*.cpp", "runtime/edge/backend/*.cpp", "runtime/edge/node/*.cpp", "runtime/edge/route/*.cpp")
    add_files("../edge/config/gateway.cpp", "../edge/services/gateway/*.cpp")
    add_defines("TAU_WITH_GATEWAY", {public = true})
    add_includedirs("runtime", "..", {public = true})
    add_packages("pace", "glaze", {public = true})
    add_deps("tau_endpoint", "tau_transfer_core", {public = true})
    if has_config("tide") then
        add_deps("tau_gateway_tide", {public = true})
    else
        remove_files("runtime/edge/core/outbound/anytls.cpp", "runtime/edge/core/outbound/vless.cpp", "runtime/edge/core/outbound/hysteria2.cpp")
    end
    if is_plat("windows", "mingw") then
        add_syslinks("iphlpapi", "ws2_32", {public = true})
        add_defines("_WIN32_WINNT=0x0A00")
    end
target_end()
target("tau_node_cli")
    set_kind("static")
    add_files("app/main.cpp")
    add_deps("tau_runtime", {public = true})
target_end()
