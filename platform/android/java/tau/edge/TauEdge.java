package tau.edge;

/**
 * Java side of libtauedge.so (platform/android/jni/tauedge_jni.c); see apps/libtauedge/include/tauedge.h for the
 * semantics. Errors throw IllegalStateException("status: message").
 *
 * <p>Typical use from a VpnService:
 *
 * <pre>
 * long node = TauEdge.create(configToml);
 * TauEdge.setProtector(node, this);                       // before start
 * TauEdge.start(node);
 * ParcelFileDescriptor tun = builder.establish();
 * TauEdge.attachTun(node, tun.detachFd(), mtu, true);     // the node owns and closes the descriptor
 * ...
 * TauEdge.networkChanged(node, linkProperties.getInterfaceName());
 * ...
 * TauEdge.destroy(node);                                  // stops it
 * </pre>
 *
 * The package name is a placeholder: renaming it means renaming the Java_tau_edge_TauEdge_* functions.
 */
public final class TauEdge {
    static {
        System.loadLibrary("tauedge");
    }

    /** Levels as in tauedge_log_level. */
    public static final int LOG_DEBUG = 0;
    public static final int LOG_INFO = 1;
    public static final int LOG_WARN = 2;
    public static final int LOG_ERROR = 3;

    /** Called on any thread, the node's runtime thread included; must return quickly. */
    public interface Logger {
        void log(int level, String message);
    }

    private TauEdge() {}

    public static native String version();

    /** Process-wide; null restores stderr (logcat drops it). */
    public static native void setLogger(Logger logger, int level);

    public static native long create(String configToml);

    public static native void destroy(long node);

    public static native void start(long node);

    public static native void stop(long node);

    /** An android.net.VpnService whose protect(int) keeps outbound sockets out of the tunnel; only while stopped. */
    public static native void setProtector(long node, Object vpnService);

    public static native void attachTun(long node, int fd, int mtu, boolean takeOwnership);

    public static native void detachTun(long node);

    public static native void networkChanged(long node, String interfaceName);

    /**
     * running, tunAttached, uptimeMs, tunPacketsIn, tunPacketsOut, tunBytesIn, tunBytesOut, tunPacketsDropped,
     * tcpConnections, udpSessions, networkChanges, reserved.
     */
    public static native long[] stats(long node);
}
