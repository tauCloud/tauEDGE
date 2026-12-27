-- Host/port, prefix and IP text codecs. No interface, device or packet stack code.
target("tau_endpoint")
    set_kind("static")
    add_files("endpoint.cpp", "listen.cpp", "normalize.cpp")
    add_packages("pace", {public = true})
    add_includedirs("../include", {public = true})
    add_headerfiles("../include/(tau/net/endpoint.hpp)", "../include/(tau/net/listen.hpp)",
                    "../include/(tau/net/normalize.hpp)", "../include/(tau/net/prefix.hpp)")
target_end()
