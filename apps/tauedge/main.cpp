#include <cstdio>
#include <print>
#include <string_view>

#include <edge/config/config.hpp>
#include <edge/node/node.hpp>
#include <glaze/json.hpp>

int tau_cluster_main(int argc, char** argv);
int tau_local_main(int argc, char** argv);
int tau_node_main(int argc, char** argv);

int main(int argc, char** argv)
{
    if (argc > 1 && std::string_view(argv[1]) == "cluster")
    {
        return tau_cluster_main(argc, argv);
    }
    if (argc > 1 && (std::string_view(argv[1]) == "mesh-listen" || std::string_view(argv[1]) == "mesh-call"))
    {
        return tau_local_main(argc, argv);
    }
    // Emit only local delivery references. Loading the gateway must never
    // implicitly create files, run another binary or restart a service.
    if (argc > 1 && std::string_view(argv[1]) == "deliveries")
    {
        if (argc != 4 || std::string_view(argv[2]) != "-c")
        {
            std::println(stderr, "usage: tauedge deliveries -c edge.toml");
            return 2;
        }
        auto config = tau::edge::config::load(argv[3], tau::edge::node::check);
        if (!config)
        {
            std::println(stderr, "invalid gateway configuration, run tauedge check for details");
            return 1;
        }
        if (!config->delivery)
        {
            std::println("[]");
            return 0;
        }
        const auto result = glz::write_json(*config->delivery);
        if (!result)
        {
            std::println(stderr, "cannot serialize delivery references");
            return 1;
        }
        std::println("{}", *result);
        return 0;
    }
    return tau_node_main(argc, argv);
}
