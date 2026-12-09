// CI link check: imports the TauEdge module (module.modulemap) and links libtauedge_bundle.a with nothing else,
// so a Network Extension needs only the header, the map and the archive. Also runs on macOS against a macOS build.
import TauEdge

tauedge_set_log_callback({ _, level, message in
    print(level.rawValue, String(cString: message!))
}, nil)

var node: OpaquePointer? = nil
let config = "[node]\nid = \"link-check\"\nroles = [\"client\"]\n"
guard tauedge_create(config, &node) == TAUEDGE_OK else {
    fatalError(String(cString: tauedge_last_error()))
}
var limits = tauedge_limits()
tauedge_default_limits(&limits)
precondition(tauedge_set_limits(node, &limits) == TAUEDGE_OK)
precondition(tauedge_start(node) == TAUEDGE_OK)
let utun = tauedge_find_utun_descriptor()
if utun >= 0 {
    precondition(tauedge_attach_tun(node, utun, 1500, Int32(TAUEDGE_FRAMING_ADDRESS_FAMILY.rawValue), 0) == TAUEDGE_OK)
}
var stats = tauedge_stats()
stats.size = UInt32(MemoryLayout<tauedge_stats>.size)
precondition(tauedge_get_stats(node, &stats) == TAUEDGE_OK && stats.running == 1)
precondition(tauedge_stop(node) == TAUEDGE_OK)
tauedge_destroy(node)
print("tauedge", String(cString: tauedge_version()), "ok")
