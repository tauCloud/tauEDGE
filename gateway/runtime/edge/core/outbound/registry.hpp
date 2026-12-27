#pragma once

#include <cstddef>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include <edge/core/outbound.hpp>

namespace tau::edge
{
/// Owns every outbound of a node, by tag.
///
/// Ownership model: outbounds that use other outbounds (a proxy's `detour`, the members of a selector or urltest
/// group) hold plain references to them, resolved when they are constructed. The registry owns all of them and
/// destroys them in the reverse order of add(), so an outbound always goes before the ones it uses. Build a node's
/// outbounds in build_order(): each one is constructed after everything it references, which also rejects cycles
/// and unknown tags before anything is built. The registry and its outbounds must outlive every io_context task that
/// uses them (stop the node's contexts first).
///
/// add() is not thread-safe; build the registry first, then share it read-only (find(), at() and the outbounds
/// themselves are safe to use from any thread).
class outbound_registry
{
public:
    outbound_registry() = default;
    outbound_registry(const outbound_registry&) = delete;
    outbound_registry& operator=(const outbound_registry&) = delete;
    outbound_registry(outbound_registry&&) noexcept = default;
    outbound_registry& operator=(outbound_registry&&) noexcept = default;
    /// Destroys the outbounds in the reverse order of add().
    ~outbound_registry();

    /// Takes ownership and returns the outbound. Throws std::invalid_argument for a null outbound, an empty tag or a
    /// tag already present.
    outbound& add(std::unique_ptr<outbound> entry);

    /// Constructs an outbound of type T in place and returns it; see add().
    template <class T, class... Args>
    T& emplace(Args&&... args)
    {
        auto entry = std::make_unique<T>(std::forward<Args>(args)...);
        auto& result = *entry;
        add(std::move(entry));
        return result;
    }

    /// The outbound with this tag, or null.
    [[nodiscard]] outbound* find(std::string_view tag) const noexcept;
    /// The outbound with this tag. Throws std::out_of_range naming the tag when there is none.
    [[nodiscard]] outbound& at(std::string_view tag) const;
    /// The outbounds in the order they were added.
    [[nodiscard]] std::vector<outbound*> all() const;

    [[nodiscard]] std::size_t size() const noexcept
    {
        return entries_.size();
    }

    [[nodiscard]] bool empty() const noexcept
    {
        return entries_.empty();
    }

private:
    std::vector<std::unique_ptr<outbound>> entries_;
};

/// One outbound's tag and the tags it references (detour, group members), for build_order().
struct outbound_dependencies
{
    std::string tag;
    std::vector<std::string> uses;
};

/// The indexes of `outbounds` in an order in which every outbound comes after all those it uses, keeping the given
/// order where the references allow it. Tags in `available` (built already, such as an implicit direct outbound)
/// may be referenced without being listed. Throws std::invalid_argument for an empty or duplicate tag, a reference
/// to an unknown tag, or a cycle (the message names the tags involved).
[[nodiscard]] std::vector<std::size_t> build_order(
    std::span<const outbound_dependencies> outbounds,
    std::span<const std::string> available = {}
);
} // namespace tau::edge
