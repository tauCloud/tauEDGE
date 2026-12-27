-- Host/port, prefix and IP text codecs. No interface, device or packet stack code.
target("tau_endpoint")
    set_kind("static")
    add_files("endpoint.cpp", "listen.cpp", "normalize.cpp", "../src/address.cpp", "../src/prefix.cpp")
    add_includedirs("../include", {public = true})
    add_headerfiles("../include/(tau/net/endpoint.hpp)", "../include/(tau/net/listen.hpp)",
                    "../include/(tau/net/normalize.hpp)", "../include/(tau/tun/address.hpp)")
target_end()
