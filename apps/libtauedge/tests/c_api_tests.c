/* The C API from a C program: lifecycle, configuration errors, log callback, TUN descriptor errors, and on POSIX
 * a socket pair standing in for a TUN descriptor. */
/* Strict C11 hides POSIX and BSD declarations such as nanosleep() and MSG_DONTWAIT on glibc. (On macOS,
 * _POSIX_C_SOURCE would hide them instead, so only glibc gets the macro.) */
#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <tauedge.h>

#ifndef _WIN32
#include <fcntl.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#endif

static int failures = 0;

#define CHECK(condition)                                                                                               \
    do                                                                                                                 \
    {                                                                                                                  \
        if (!(condition))                                                                                              \
        {                                                                                                              \
            fprintf(                                                                                                   \
                stderr,                                                                                                \
                "%s:%d: CHECK(%s) failed (last error: %s)\n",                                                          \
                __FILE__,                                                                                              \
                __LINE__,                                                                                              \
                #condition,                                                                                            \
                tauedge_last_error()                                                                                   \
            );                                                                                                         \
            ++failures;                                                                                                \
        }                                                                                                              \
    } while (0)

static const char* const valid_config = "[node]\n"
                                        "id = \"phone\"\n"
                                        "roles = [\"client\"]\n"
                                        "\n"
                                        "[log]\n"
                                        "level = \"debug\"\n";

/* Log calls are serialized by the library; the counts are read after tauedge_stop() joined the runtime thread. */
struct log_record
{
    int messages;
    int warnings;
    int started;
};

static void on_log(void* context, tauedge_log_level level, const char* message)
{
    struct log_record* record = (struct log_record*)context;
    ++record->messages;
    if (level >= TAUEDGE_LOG_WARN)
    {
        ++record->warnings;
    }
    if (strstr(message, "started") != NULL)
    {
        ++record->started;
    }
}

static int protect_calls = 0;

static int on_protect(void* context, int fd)
{
    (void)context;
    (void)fd;
    ++protect_calls;
    return 1;
}

static void test_version(void)
{
    CHECK(tauedge_version() != NULL && strcmp(tauedge_version(), TAU_HOST_VERSION) == 0);
    CHECK(strcmp(tauedge_status_string(TAUEDGE_OK), "ok") == 0);
}

static void test_bad_config(void)
{
    tauedge_node* node = (tauedge_node*)1;
    CHECK(tauedge_create(NULL, &node) == TAUEDGE_ERROR_INVALID_ARGUMENT);
    CHECK(node == NULL);
    CHECK(tauedge_create(valid_config, NULL) == TAUEDGE_ERROR_INVALID_ARGUMENT);

    /* An explicit service list cannot turn the TUN SDK into a gateway. Legacy roles are still accepted. */
    CHECK(tauedge_create("[node]\nid = \"edge\"\nservices = [\"gateway\"]\n", &node) == TAUEDGE_ERROR_INVALID_CONFIG);
    CHECK(node == NULL);
    CHECK(strstr(tauedge_last_error(), "node.services") != NULL);
    CHECK(tauedge_create("[node]\nid = \"phone\"\nservices = [\"tun\"]\n", &node) == TAUEDGE_OK);
    tauedge_destroy(node);
    node = NULL;

    /* Syntax error. */
    CHECK(tauedge_create("[node\nid = ", &node) == TAUEDGE_ERROR_INVALID_CONFIG);
    CHECK(node == NULL);
    CHECK(strlen(tauedge_last_error()) > 0);

    /* Parses, but does not validate: every problem is listed with its path. */
    CHECK(tauedge_create("[node]\nid = \"\"\n[log]\nlevel = \"loud\"\n", &node) == TAUEDGE_ERROR_INVALID_CONFIG);
    CHECK(strstr(tauedge_last_error(), "node.id") != NULL);
    CHECK(strstr(tauedge_last_error(), "node.roles") != NULL);
    CHECK(strstr(tauedge_last_error(), "log.level") != NULL);

    /* Valid TOML and schema, but the pipeline needs a DNS client for this strategy. */
    CHECK(
        tauedge_create(
            "[node]\nid = \"phone\"\nroles = [\"client\"]\n"
            "[route]\nresolve_strategy = \"prefer_ipv4\"\n",
            &node
        )
        == TAUEDGE_ERROR_INVALID_CONFIG
    );
    CHECK(node == NULL);
    CHECK(strstr(tauedge_last_error(), "route.resolve_strategy") != NULL);

    CHECK(
        tauedge_create(
            "[node]\nid = \"phone\"\nroles = [\"client\"]\n"
            "[[outbound]]\ntag = \"hop\"\ntype = \"hysteria2\"\n"
            "server = \"127.0.0.1:443\"\npassword = \"test\"\nserver_ports = [\"443:445\"]\n",
            &node
        )
        == TAUEDGE_OK
    );
    CHECK(tauedge_set_protect_callback(node, on_protect, NULL) == TAUEDGE_ERROR_INVALID_CONFIG);
    CHECK(strstr(tauedge_last_error(), "server_ports") != NULL);
    tauedge_destroy(node);

    CHECK(
        tauedge_create(
            "[node]\nid = \"phone\"\nroles = [\"client\"]\n"
            "[[dns.servers]]\ntag = \"system\"\naddress = \"local\"\n",
            &node
        )
        == TAUEDGE_OK
    );
    CHECK(tauedge_set_protect_callback(node, on_protect, NULL) == TAUEDGE_ERROR_INVALID_CONFIG);
    CHECK(strstr(tauedge_last_error(), "protected DNS") != NULL);
    tauedge_destroy(node);
}

static void test_lifecycle(void)
{
    struct log_record record = {0, 0, 0};
    tauedge_node* node = NULL;
    tauedge_stats stats;
    tauedge_limits limits;

    tauedge_set_log_callback(on_log, &record);
    CHECK(tauedge_create(valid_config, &node) == TAUEDGE_OK);
    if (node == NULL)
    {
        return;
    }

    tauedge_default_limits(&limits);
    CHECK(limits.size == sizeof(limits));
    CHECK(limits.max_tcp_connections > 0 && limits.tcp_receive_buffer >= 4096);
    CHECK(tauedge_set_limits(node, &limits) == TAUEDGE_OK);
    limits.max_tcp_connections = 0;
    CHECK(tauedge_set_limits(node, &limits) == TAUEDGE_ERROR_INVALID_ARGUMENT);
    tauedge_default_limits(&limits);
    CHECK(tauedge_set_protect_callback(node, on_protect, NULL) == TAUEDGE_OK);

    memset(&stats, 0, sizeof(stats));
    stats.size = sizeof(stats);
    CHECK(tauedge_get_stats(node, &stats) == TAUEDGE_OK);
    CHECK(stats.running == 0);

    CHECK(tauedge_start(node) == TAUEDGE_OK);
    CHECK(tauedge_start(node) == TAUEDGE_ERROR_INVALID_STATE);
    CHECK(tauedge_set_limits(node, &limits) == TAUEDGE_ERROR_INVALID_STATE);
    CHECK(tauedge_set_protect_callback(node, NULL, NULL) == TAUEDGE_ERROR_INVALID_STATE);
    CHECK(tauedge_notify_network_change(node, "wlan0") == TAUEDGE_OK);
    CHECK(tauedge_notify_network_change(node, NULL) == TAUEDGE_OK);

    stats.size = sizeof(stats);
    CHECK(tauedge_get_stats(node, &stats) == TAUEDGE_OK);
    CHECK(stats.size == sizeof(stats));
    CHECK(stats.running == 1);
    CHECK(stats.network_changes == 2);

    CHECK(tauedge_stop(node) == TAUEDGE_OK);
    CHECK(tauedge_stop(node) == TAUEDGE_OK);
    stats.size = sizeof(stats);
    CHECK(tauedge_get_stats(node, &stats) == TAUEDGE_OK);
    CHECK(stats.running == 0 && stats.uptime_ms == 0);

    /* A stopped node starts again, with a fresh runtime. */
    CHECK(tauedge_start(node) == TAUEDGE_OK);
    CHECK(tauedge_stop(node) == TAUEDGE_OK);

    CHECK(record.messages >= 4);
    CHECK(record.started == 2);
    CHECK(protect_calls == 0); /* nothing connects without the engine */

    /* destroy() stops a running node. */
    CHECK(tauedge_start(node) == TAUEDGE_OK);
    tauedge_destroy(node);
    tauedge_destroy(NULL);
    tauedge_set_log_callback(NULL, NULL);
}

static void test_attach_errors(void)
{
    tauedge_node* node = NULL;
    CHECK(tauedge_create(valid_config, &node) == TAUEDGE_OK);
    if (node == NULL)
    {
        return;
    }
    CHECK(tauedge_attach_tun(NULL, 3, 1500, TAUEDGE_FRAMING_NONE, 0) == TAUEDGE_ERROR_INVALID_ARGUMENT);
    CHECK(tauedge_attach_tun(node, 0, 100, TAUEDGE_FRAMING_NONE, 0) == TAUEDGE_ERROR_INVALID_ARGUMENT);
    CHECK(tauedge_attach_tun(node, 0, 1500, 7, 0) == TAUEDGE_ERROR_INVALID_ARGUMENT);
#ifdef _WIN32
    CHECK(tauedge_attach_tun(node, -1, 1500, TAUEDGE_FRAMING_NONE, 0) == TAUEDGE_ERROR_UNSUPPORTED);
#else
    CHECK(tauedge_attach_tun(node, -1, 1500, TAUEDGE_FRAMING_NONE, 0) == TAUEDGE_ERROR_BAD_DESCRIPTOR);
    CHECK(strlen(tauedge_last_error()) > 0);
    /* Not open (the number is far above anything this process uses). */
    CHECK(tauedge_attach_tun(node, 1000000, 1500, TAUEDGE_FRAMING_NONE, 0) == TAUEDGE_ERROR_BAD_DESCRIPTOR);
    CHECK(tauedge_start(node) == TAUEDGE_OK);
    CHECK(tauedge_attach_tun(node, -1, 1500, TAUEDGE_FRAMING_ADDRESS_FAMILY, 1) == TAUEDGE_ERROR_BAD_DESCRIPTOR);
    CHECK(tauedge_stop(node) == TAUEDGE_OK);
#endif
    CHECK(tauedge_detach_tun(node) == TAUEDGE_OK);
#if !defined(__APPLE__)
    CHECK(tauedge_find_utun_descriptor() == -1);
#endif
    tauedge_destroy(node);
}

#ifndef _WIN32
static void sleep_ms(long milliseconds)
{
    struct timespec delay;
    delay.tv_sec = milliseconds / 1000;
    delay.tv_nsec = (milliseconds % 1000) * 1000000L;
    nanosleep(&delay, NULL);
}

/* Wait until the engine has read `count` packets (at most two seconds). */
static int wait_for_packets(tauedge_node* node, uint64_t count)
{
    tauedge_stats stats;
    int attempt;
    for (attempt = 0; attempt < 200; ++attempt)
    {
        memset(&stats, 0, sizeof(stats));
        stats.size = sizeof(stats);
        if (tauedge_get_stats(node, &stats) == TAUEDGE_OK && stats.tun_packets_in >= count)
        {
            return 1;
        }
        sleep_ms(10);
    }
    return 0;
}

/* An IPv4 header alone, protocol 253 (RFC 3692 experimentation): a well-formed packet that nothing answers. */
static void make_packet(unsigned char packet[20])
{
    unsigned long sum = 0;
    int i;
    memset(packet, 0, 20);
    packet[0] = 0x45;
    packet[3] = 20;
    packet[8] = 64;
    packet[9] = 253;
    packet[12] = 10;
    packet[15] = 2;
    packet[16] = 10;
    packet[19] = 1;
    for (i = 0; i < 20; i += 2)
    {
        sum += (unsigned long)(packet[i] << 8 | packet[i + 1]);
    }
    while (sum >> 16)
    {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    packet[10] = (unsigned char)(~sum >> 8);
    packet[11] = (unsigned char)(~sum & 0xff);
}

static unsigned checksum(const unsigned char* data, int length)
{
    unsigned long sum = 0;
    int i;
    for (i = 0; i + 1 < length; i += 2)
    {
        sum += (unsigned long)(data[i] << 8 | data[i + 1]);
    }
    while (sum >> 16)
    {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    return (unsigned)(~sum & 0xffff);
}

/* An ICMP echo request from 10.0.0.2 to 10.0.0.1 (id 0x7461, sequence 1); the engine's stack answers every echo. */
static void make_echo_request(unsigned char packet[28])
{
    unsigned sum;
    make_packet(packet);
    packet[3] = 28;
    packet[9] = 1; /* ICMP */
    packet[10] = 0;
    packet[11] = 0;
    sum = checksum(packet, 20);
    packet[10] = (unsigned char)(sum >> 8);
    packet[11] = (unsigned char)(sum & 0xff);
    memset(packet + 20, 0, 8);
    packet[20] = 8; /* echo request */
    packet[24] = 0x74;
    packet[25] = 0x61;
    packet[27] = 1;
    sum = checksum(packet + 20, 8);
    packet[22] = (unsigned char)(sum >> 8);
    packet[23] = (unsigned char)(sum & 0xff);
}

/* Reads one packet from `fd` within two seconds; returns its size, or -1. */
static int read_packet(int fd, unsigned char* buffer, int size)
{
    int attempt;
    for (attempt = 0; attempt < 200; ++attempt)
    {
        const ssize_t got = recv(fd, buffer, (size_t)size, MSG_DONTWAIT);
        if (got >= 0)
        {
            return (int)got;
        }
        sleep_ms(10);
    }
    return -1;
}

/* A datagram socket pair keeps packet boundaries like a TUN descriptor (Android framing). */
static void test_attach_socket_pair(void)
{
    tauedge_node* node = NULL;
    tauedge_stats stats;
    unsigned char packet[20];
    unsigned char echo[28];
    unsigned char reply[64];
    int pair[2];
    int other[2];

    CHECK(socketpair(AF_UNIX, SOCK_DGRAM, 0, pair) == 0);
    CHECK(socketpair(AF_UNIX, SOCK_DGRAM, 0, other) == 0);
    CHECK(tauedge_create(valid_config, &node) == TAUEDGE_OK);
    if (node == NULL)
    {
        return;
    }
    make_packet(packet);

    /* Attached before start: the engine starts with the node. The node owns pair[0]. */
    CHECK(tauedge_attach_tun(node, pair[0], 1500, TAUEDGE_FRAMING_NONE, 1) == TAUEDGE_OK);
    CHECK(tauedge_attach_tun(node, pair[0], 1500, TAUEDGE_FRAMING_NONE, 1) == TAUEDGE_ERROR_INVALID_ARGUMENT);
    CHECK(tauedge_start(node) == TAUEDGE_OK);
    CHECK(write(pair[1], packet, sizeof(packet)) == (ssize_t)sizeof(packet));
    CHECK(write(pair[1], packet, sizeof(packet)) == (ssize_t)sizeof(packet));
    CHECK(wait_for_packets(node, 2));

    /* The engine's stack answers an echo request: packets flow both ways. */
    make_echo_request(echo);
    CHECK(write(pair[1], echo, sizeof(echo)) == (ssize_t)sizeof(echo));
    CHECK(read_packet(pair[1], reply, sizeof(reply)) == (int)sizeof(echo));
    CHECK(reply[9] == 1 && reply[20] == 0);        /* ICMP echo reply */
    CHECK(reply[12] == 10 && reply[15] == 1);      /* from 10.0.0.1 */
    CHECK(reply[24] == 0x74 && reply[25] == 0x61); /* same identifier */
    CHECK(wait_for_packets(node, 3));

    /* Replaced while running: the caller keeps other[0]. */
    CHECK(tauedge_attach_tun(node, other[0], 1500, TAUEDGE_FRAMING_NONE, 0) == TAUEDGE_OK);
    CHECK(write(other[1], packet, sizeof(packet)) == (ssize_t)sizeof(packet));
    CHECK(wait_for_packets(node, 4));

    memset(&stats, 0, sizeof(stats));
    stats.size = sizeof(stats);
    CHECK(tauedge_get_stats(node, &stats) == TAUEDGE_OK);
    CHECK(stats.tun_attached == 1);
    CHECK(stats.tun_bytes_in == 3 * sizeof(packet) + sizeof(echo));
    CHECK(stats.tun_packets_out == 1);
    CHECK(stats.tun_bytes_out == sizeof(echo));

    /* Stop and start keep the descriptor attached. */
    CHECK(tauedge_stop(node) == TAUEDGE_OK);
    CHECK(tauedge_start(node) == TAUEDGE_OK);
    CHECK(write(other[1], packet, sizeof(packet)) == (ssize_t)sizeof(packet));
    CHECK(wait_for_packets(node, 5));

    CHECK(tauedge_detach_tun(node) == TAUEDGE_OK);
    stats.size = sizeof(stats);
    CHECK(tauedge_get_stats(node, &stats) == TAUEDGE_OK);
    CHECK(stats.tun_attached == 0);
    CHECK(tauedge_stop(node) == TAUEDGE_OK);
    tauedge_destroy(node);

    /* The node closed pair[0] when it was replaced; other[0] is still the caller's. */
    CHECK(fcntl(pair[0], F_GETFD) == -1);
    CHECK(fcntl(other[0], F_GETFD) != -1);
    close(pair[1]);
    close(other[0]);
    close(other[1]);
}
#endif

int main(void)
{
    test_version();
    test_bad_config();
    test_lifecycle();
    test_attach_errors();
#ifndef _WIN32
    test_attach_socket_pair();
#endif
    if (failures != 0)
    {
        fprintf(stderr, "%d check(s) failed\n", failures);
        return 1;
    }
    printf("libtauedge C API: all checks passed\n");
    return 0;
}
