#include <pace/net/address.hpp>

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
    const auto parsed = pace::net::host_port::parse(text, pace::net::port_policy::allow_zero);
    if (!parsed)
    {
        return std::unexpected("listen address needs a host and port (0 picks a free one)");
    }
    const auto address = pace::net::ip_address::parse(parsed->host);
    if (!address)
    {
        return std::unexpected("listen host must be an IP address");
    }
    result.host = address->to_string();
    result.port = parsed->port;
    return result;
}
} // namespace tau::net
