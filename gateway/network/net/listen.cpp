#include <format>

#include <tau/net/listen.hpp>

namespace tau::net
{
std::expected<listen_address, std::string> parse_listen(std::string_view text)
{
    listen_address result;
    if (const auto slash = text.rfind('/'); slash != std::string_view::npos)
    {
        const auto suffix = text.substr(slash + 1);
        if (suffix == "tcp")
        {
            result.transport = transport::tcp;
        }
        else if (suffix == "udp")
        {
            result.transport = transport::udp;
        }
        else
        {
            return std::unexpected(std::format("unknown transport suffix \"/{}\" (use /tcp or /udp)", suffix));
        }
        text = text.substr(0, slash);
    }
    auto parsed = tau::net::parse_destination(text);
    if (!parsed)
    {
        return std::unexpected(parsed.error());
    }
    if (parsed->is_domain())
    {
        return std::unexpected("listen host must be an IP address");
    }
    if (parsed->port == 0 && !text.ends_with(":0"))
    {
        return std::unexpected("listen address needs a port (0 picks a free one)");
    }
    result.host = tau::net::format_host(parsed->host);
    result.port = parsed->port;
    return result;
}
} // namespace tau::net
