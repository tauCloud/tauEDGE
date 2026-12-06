// libFuzzer entry for everything that reads packets from the device: the parsers, flow_shard(), the GSO
// splitter and a stack that keeps its state (connections, reassembly, UDP sessions) across inputs.
//
//   xmake f -P libs/tau_tun -o build-fuzz --toolchain=clang --fuzz=y -y
//   xmake build -P libs/tau_tun tau_tun_fuzz
//   build-fuzz/.../tau_tun_fuzz -max_total_time=60 corpus/
#include "fuzz_targets.hpp"

#include <cstddef>
#include <cstdint>

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size)
{
    tau::tun::fuzz::one_input(std::as_bytes(std::span(data, size)));
    return 0;
}
