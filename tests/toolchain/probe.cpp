// Compiles and runs only if the toolchain supports what tauEDGE uses from C++23 and glaze.
#include <glaze/toml.hpp>

#include <expected>
#include <format>
#include <optional>
#include <print>
#include <span>
#include <string>
#include <vector>

struct inner
{
    std::string name;
    std::vector<std::string> values;
};

struct document
{
    std::string id;
    std::optional<inner> section;
    std::vector<inner> items;
};

static std::expected<int, std::string> twice(int value)
{
    if (value < 0)
    {
        return std::unexpected("negative");
    }
    return value * 2;
}

int main()
{
    document doc;
    constexpr std::string_view text = "id = \"probe\"\nsection = {name = \"s\", values = [\"a\"]}\n"
                                      "[[items]]\nname = \"x\"\nvalues = [\"1\", \"2\"]\n";
    if (const auto error = glz::read_toml(doc, text))
    {
        std::println(stderr, "glaze read failed: {}", glz::format_error(error, text));
        return 1;
    }
    const auto written = glz::write_toml(doc);
    if (!written || doc.items.size() != 1 || !doc.section || !twice(21) || *twice(21) != 42)
    {
        std::println(stderr, "probe failed");
        return 1;
    }
    std::println("toolchain ok: C++ {} with glaze, {} bytes of TOML", __cplusplus, written->size());
    return 0;
}
