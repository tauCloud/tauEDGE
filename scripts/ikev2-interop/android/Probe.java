package test.tauedge.ike;

import android.app.Activity;
import android.net.ConnectivityManager;
import android.net.Ikev2VpnProfile;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.RouteInfo;
import android.net.VpnManager;
import android.net.ipsec.ike.*;
import android.os.Bundle;
import android.os.SystemClock;
import android.system.OsConstants;
import android.util.Log;

import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.concurrent.atomic.AtomicBoolean;

// Disposable emulator only. Android's platform VPN owns IKE negotiation, ESP and the IP interface.
public final class Probe extends Activity {
    private static final AtomicBoolean started = new AtomicBoolean();
    private static final String TAG = "TauEdgeIKE";

    private static IkeKeyIdIdentification identity(String name) {
        return new IkeKeyIdIdentification(name.getBytes(StandardCharsets.US_ASCII));
    }

    private static Ikev2VpnProfile profile(byte[] key) {
        IkeSaProposal ike = new IkeSaProposal.Builder()
            .addEncryptionAlgorithm(SaProposal.ENCRYPTION_ALGORITHM_AES_GCM_16, 256)
            .addPseudorandomFunction(SaProposal.PSEUDORANDOM_FUNCTION_SHA2_256)
            .addDhGroup(SaProposal.DH_GROUP_2048_BIT_MODP)
            .build();
        ChildSaProposal child = new ChildSaProposal.Builder()
            .addEncryptionAlgorithm(SaProposal.ENCRYPTION_ALGORITHM_AES_GCM_16, 256)
            .build();
        IkeSessionParams params = new IkeSessionParams.Builder()
            .setServerHostname("10.0.2.2")
            .setLocalIdentification(identity("alice"))
            .setRemoteIdentification(identity("edge"))
            .setAuthPsk(key)
            .addIkeSaProposal(ike)
            .addIkeOption(IkeSessionParams.IKE_OPTION_MOBIKE)
            .build();
        TunnelModeChildSessionParams tunnel = new TunnelModeChildSessionParams.Builder()
            .addChildSaProposal(child)
            .addInternalAddressRequest(OsConstants.AF_INET)
            .build();
        return new Ikev2VpnProfile.Builder(new IkeTunnelConnectionParams(params, tunnel))
            .setMaxMtu(1400).build();
    }

    private void checkTunnel() throws Exception {
        ConnectivityManager cm = getSystemService(ConnectivityManager.class);
        InetAddress peer = InetAddress.getByName("10.23.0.2");
        Network candidate = null;
        long readySince = 0;
        for (int i = 0; i < 120; ++i) {
            Network net = cm.getActiveNetwork();
            NetworkCapabilities caps = net == null ? null : cm.getNetworkCapabilities(net);
            LinkProperties props = net == null ? null : cm.getLinkProperties(net);
            if (caps == null || !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) || props == null ||
                !props.getLinkAddresses().stream().anyMatch(a -> "10.23.0.1".equals(a.getAddress().getHostAddress())) ||
                !props.getRoutes().stream().anyMatch(r -> r.getType() == RouteInfo.RTN_UNICAST && r.matches(peer))) {
                candidate = null;
                Thread.sleep(250);
                continue;
            }
            // The AVD can publish the VPN address while it is still migrating the initial
            // Child SA. Require the same network and route for two seconds before sending.
            if (!net.equals(candidate)) {
                candidate = net;
                readySince = SystemClock.elapsedRealtime();
            }
            if (SystemClock.elapsedRealtime() - readySince < 2000) {
                Thread.sleep(250);
                continue;
            }
            Log.i(TAG, "VPN " + net + " ready on " + props.getInterfaceName());
            try (DatagramSocket socket = new DatagramSocket()) {
                net.bindSocket(socket);
                socket.connect(peer, 10987);
                socket.setSoTimeout(3000);
                SecureRandom random = new SecureRandom();
                for (int round = 0; round < 3; ++round) {
                    byte[] challenge = new byte[16];
                    random.nextBytes(challenge);
                    socket.send(new DatagramPacket(challenge, challenge.length));
                    DatagramPacket reply = new DatagramPacket(new byte[64], 64);
                    socket.receive(reply);
                    if (!Arrays.equals(challenge, Arrays.copyOf(reply.getData(), reply.getLength()))) {
                        throw new IllegalStateException("incorrect UDP reply");
                    }
                }
            }
            return;
        }
        throw new IllegalStateException("no stable VPN with assigned address and route to " + peer);
    }

    private void runProbe() {
        VpnManager vpn = getSystemService(VpnManager.class);
        try {
            try (java.io.InputStream secret = getAssets().open("alice.psk")) {
                if (vpn.provisionVpnProfile(profile(secret.readAllBytes())) != null) {
                    throw new IllegalStateException("Missing platform VPN grant on AVD");
                }
            }
            for (int round = 1; round <= 2; round++) {
                vpn.startProvisionedVpnProfileSession();
                checkTunnel();
                Log.i(TAG, "UDP challenge round " + round + " passed");
                vpn.stopProvisionedVpnProfile();
                Thread.sleep(1500);
            }
            vpn.deleteProvisionedVpnProfile();
            Log.i(TAG, "PASS Android platform IKEv2, ESP and reconnect");
        } catch (Exception e) {
            Log.e(TAG, "FAIL Android platform IKEv2", e);
        } finally {
            finish();
        }
    }

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        // Configuration changes during first boot can recreate the activity.
        // This process owns just one test session and one VPN profile.
        if (started.compareAndSet(false, true)) {
            new Thread(this::runProbe).start();
        }
    }
}
