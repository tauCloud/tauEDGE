/*
 * libtauedge: the C API of a tauEDGE node, for mobile apps (Android VpnService, iOS NEPacketTunnelProvider) and
 * for embedding.
 *
 * Threading
 * ---------
 * A started node runs its own runtime thread. Every function may be called from any thread, except that
 * tauedge_stop() and tauedge_destroy() must not be called from a callback (they wait for the runtime thread).
 * Callbacks (log, socket protection) may run on the runtime thread or on the thread that called into the API;
 * they must return quickly and must not call back into libtauedge, except tauedge_last_error().
 *
 * Errors
 * ------
 * Functions return TAUEDGE_OK or an error code. After an error, tauedge_last_error() describes it on the
 * calling thread. Enumerations are taken as int, so an unknown value is reported instead of being undefined
 * behavior on the C++ side.
 */
#ifndef TAUEDGE_H
#define TAUEDGE_H

#include <stddef.h>
#include <stdint.h>

#if defined(_WIN32) && defined(TAUEDGE_SHARED)
#if defined(TAUEDGE_BUILDING)
#define TAUEDGE_API __declspec(dllexport)
#else
#define TAUEDGE_API __declspec(dllimport)
#endif
#elif defined(__GNUC__) || defined(__clang__)
#define TAUEDGE_API __attribute__((visibility("default")))
#else
#define TAUEDGE_API
#endif

/* Macros rather than a literal extern "C" block, so formatters do not indent the whole header. */
#ifdef __cplusplus
#define TAUEDGE_BEGIN_DECLS                                                                                            \
    extern "C"                                                                                                         \
    {
#define TAUEDGE_END_DECLS }
#else
#define TAUEDGE_BEGIN_DECLS
#define TAUEDGE_END_DECLS
#endif

TAUEDGE_BEGIN_DECLS

/* Bumped when a function or struct of this header changes incompatibly. */
#define TAUEDGE_API_VERSION 1

typedef enum tauedge_status
{
    TAUEDGE_OK = 0,
    TAUEDGE_ERROR_INVALID_ARGUMENT = 1, /* a null pointer, an out-of-range value */
    TAUEDGE_ERROR_INVALID_CONFIG = 2,   /* the TOML does not parse or does not validate */
    TAUEDGE_ERROR_INVALID_STATE = 3,    /* e.g. start while running, stop from a callback */
    TAUEDGE_ERROR_BAD_DESCRIPTOR = 4,   /* the TUN descriptor is not an open descriptor */
    TAUEDGE_ERROR_UNSUPPORTED = 5,      /* not available on this platform */
    TAUEDGE_ERROR_SYSTEM = 6,           /* an operating system call failed */
    TAUEDGE_ERROR_INTERNAL = 7          /* out of memory or an unexpected failure */
} tauedge_status;

typedef enum tauedge_log_level
{
    TAUEDGE_LOG_DEBUG = 0,
    TAUEDGE_LOG_INFO = 1,
    TAUEDGE_LOG_WARN = 2,
    TAUEDGE_LOG_ERROR = 3
} tauedge_log_level;

/* How packets on the TUN descriptor are framed. */
typedef enum tauedge_framing
{
    TAUEDGE_FRAMING_NONE = 0,          /* raw IP packets: Android VpnService */
    TAUEDGE_FRAMING_ADDRESS_FAMILY = 1 /* a 4-byte address family before each packet: iOS/macOS utun */
} tauedge_framing;

/* A node. Opaque; create with tauedge_create(), free with tauedge_destroy(). */
typedef struct tauedge_node tauedge_node;

/*
 * Memory limits of the TUN path (the iOS Network Extension is killed above about 50 MB). TCP buffers grow on
 * demand up to their limit, so the worst case is about
 *   max_tcp_connections * (tcp_send_buffer + tcp_receive_buffer) + max_reassembly_bytes.
 * Set `size` to sizeof(tauedge_limits) before passing the struct in.
 */
typedef struct tauedge_limits
{
    uint32_t size;
    uint32_t max_tcp_connections;  /* beyond this new connections are refused */
    uint32_t max_udp_sessions;     /* beyond this the least recently active session is closed */
    uint32_t tcp_send_buffer;      /* bytes per connection, towards the app */
    uint32_t tcp_receive_buffer;   /* bytes per connection, from the app; bounds the advertised window */
    uint32_t max_reassembly_bytes; /* IP fragments held for reassembly */
} tauedge_limits;

/* Counters of a node. Set `size` to sizeof(tauedge_stats) before the call. */
typedef struct tauedge_stats
{
    uint32_t size;
    uint32_t running;      /* 1 while the runtime thread runs */
    uint32_t tun_attached; /* 1 while a TUN descriptor is attached */
    uint32_t reserved;
    uint64_t uptime_ms;       /* since the last start; 0 when stopped */
    uint64_t tun_packets_in;  /* read from the TUN descriptor */
    uint64_t tun_packets_out; /* written to the TUN descriptor */
    uint64_t tun_bytes_in;
    uint64_t tun_bytes_out;
    uint64_t tun_packets_dropped;
    uint64_t tcp_connections; /* currently open through the TUN */
    uint64_t udp_sessions;    /* currently open through the TUN */
    uint64_t network_changes; /* tauedge_notify_network_change() calls since creation */
} tauedge_stats;

/* Write `message` (UTF-8, NUL-terminated, valid only during the call). */
typedef void (*tauedge_log_fn)(void* context, tauedge_log_level level, const char* message);

/*
 * Keep a socket out of the tunnel before it connects (Android: VpnService.protect(fd)). Return nonzero on
 * success; a failure closes that connection.
 */
typedef int (*tauedge_protect_fn)(void* context, int fd);

/* The library version, e.g. "0.1.0-alpha.1". */
TAUEDGE_API const char* tauedge_version(void);

/* A static English description of a status code. */
TAUEDGE_API const char* tauedge_status_string(int status);

/*
 * The message of the last error on the calling thread ("" if none). Valid until the next libtauedge call on
 * this thread.
 */
TAUEDGE_API const char* tauedge_last_error(void);

/*
 * Send every log message of the process to `callback` (null restores stderr). Process-wide: all nodes share
 * it. The level filter comes from the configuration's [log] level of the last node started, or from
 * tauedge_set_log_level().
 */
TAUEDGE_API void tauedge_set_log_callback(tauedge_log_fn callback, void* context);
TAUEDGE_API void tauedge_set_log_level(int level); /* a tauedge_log_level; others are ignored */

/* Fill `limits` with the defaults for mobile (sized for the iOS Network Extension); sets `size`. */
TAUEDGE_API void tauedge_default_limits(tauedge_limits* limits);

/*
 * Create a stopped node from a tauedge.toml document (UTF-8, NUL-terminated). The configuration is parsed and
 * validated here. TAUEDGE_ERROR_INVALID_CONFIG lists every problem in tauedge_last_error().
 * An explicit node.services list must include "tun". Gateway listeners run in the tauedge executable.
 */
TAUEDGE_API tauedge_status tauedge_create(const char* config_toml, tauedge_node** out);

/* Stop the node if it runs and free it, closing an attached descriptor it owns. Null is ignored. */
TAUEDGE_API void tauedge_destroy(tauedge_node* node);

/* Start the runtime thread. TAUEDGE_ERROR_INVALID_STATE if it already runs. A stopped node can start again. */
TAUEDGE_API tauedge_status tauedge_start(tauedge_node* node);

/* Stop the runtime thread and wait for it. Stopping a stopped node succeeds. */
TAUEDGE_API tauedge_status tauedge_stop(tauedge_node* node);

/* Change the limits; only while stopped (TAUEDGE_ERROR_INVALID_STATE otherwise). */
TAUEDGE_API tauedge_status tauedge_set_limits(tauedge_node* node, const tauedge_limits* limits);

/*
 * Set the socket protection callback (null removes it); only while stopped. Without one, outbound sockets
 * are not protected, which on Android loops them back into the tunnel. Setting a callback with Hysteria 2
 * server_ports returns TAUEDGE_ERROR_INVALID_CONFIG because port hopping uses an unprotected socket.
 * Configured DNS servers must have a numeric address or bootstrap IPs. The local resolver has no socket
 * that the callback can protect. Violations return TAUEDGE_ERROR_INVALID_CONFIG at registration.
 */
TAUEDGE_API tauedge_status tauedge_set_protect_callback(tauedge_node* node, tauedge_protect_fn callback, void* context);

/*
 * Hand the node the TUN descriptor configured by the system VPN framework, replacing any attached one. Works
 * stopped or running. The descriptor is switched to non-blocking mode. With `take_ownership` nonzero the node
 * closes it on detach, replacement or destroy (Android: pass ParcelFileDescriptor.detachFd()); otherwise the
 * caller keeps it open until detached.
 * TAUEDGE_ERROR_BAD_DESCRIPTOR if `fd` is not open; TAUEDGE_ERROR_INVALID_ARGUMENT for an MTU outside
 * 576..65535 or a `framing` that is not a tauedge_framing.
 */
TAUEDGE_API tauedge_status
tauedge_attach_tun(tauedge_node* node, int fd, uint32_t mtu, int framing, int take_ownership);

/* Detach the TUN descriptor (closing it if owned). Detaching when none is attached succeeds. */
TAUEDGE_API tauedge_status tauedge_detach_tun(tauedge_node* node);

/*
 * iOS/macOS: the utun descriptor of the current NEPacketTunnelProvider process, or -1 if there is none (and
 * on every other platform).
 */
TAUEDGE_API int tauedge_find_utun_descriptor(void);

/*
 * Tell the node that the default network changed (Android ConnectivityManager callback, iOS
 * NWPathMonitor). `interface_name` (may be null) names the new default interface. The node re-establishes
 * outbound connections that were bound to the old one. Ignored while stopped.
 */
TAUEDGE_API tauedge_status tauedge_notify_network_change(tauedge_node* node, const char* interface_name);

/* Copy the counters into `stats`, whose `size` must be set (at most sizeof(tauedge_stats) bytes are written). */
TAUEDGE_API tauedge_status tauedge_get_stats(const tauedge_node* node, tauedge_stats* stats);

TAUEDGE_END_DECLS

#endif /* TAUEDGE_H */
