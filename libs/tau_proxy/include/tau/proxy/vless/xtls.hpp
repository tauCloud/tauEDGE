#pragma once

#include <pace/runtime/task.hpp>

#include <cstddef>
#include <span>

#include <tau/proxy/session.hpp>

namespace tau::proxy::vless
{
/// An outer TLS 1.3 connection (REALITY, or a TLS server stream) that XTLS Vision can leave, one direction at a time,
/// for the raw transport underneath, as Xray's Vision does with Go's tls.Conn (its `input` and `rawInput` buffers).
///
/// The stream members carry TLS plaintext. read_some() must not decrypt beyond the record it is returning bytes
/// from: when Vision sees its "direct" command at the end of a record, the bytes after that record on the wire are
/// no longer TLS.
///
/// reality::connection implements it. A pace::tls::stream cannot yet (it leaves TLS in both directions at once:
/// TabNahida/PACE#56), so VLESS + TLS + Vision without REALITY is not served for now.
class xtls_connection : public tau::proxy::stream
{
public:
    /// Whether the outer layer negotiated TLS 1.3; Vision refuses anything else.
    [[nodiscard]] virtual bool is_tls13() const noexcept = 0;

    /// Leaves TLS for reading on the first call. Returns, in order: plaintext of records already decrypted and not
    /// yet returned by read_some(), transport bytes TLS read ahead but did not process, then the transport's bytes.
    /// 0 at end of stream. read_some() must not be called afterwards.
    virtual pace::task<std::size_t> read_raw(std::span<std::byte> buffer) = 0;

    /// Leaves TLS for writing on the first call (without close_notify, now or later) and writes straight to the
    /// transport. write_all() must not be called afterwards; shutdown_write() then shuts the transport's write side.
    virtual pace::task<void> write_raw(std::span<const std::byte> bytes) = 0;
};
} // namespace tau::proxy::vless
