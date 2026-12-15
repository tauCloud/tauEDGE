package test.tauedge.ike;

import android.app.Activity;
import android.content.Intent;
import android.net.ConnectivityManager;
import android.net.Ikev2VpnProfile;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.VpnManager;
import android.net.ipsec.ike.*;
import android.os.Bundle;
import android.system.OsConstants;
import android.util.Log;

import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Arrays;

// Disposable emulator only. Android's platform VPN owns IKE negotiation, ESP and the IP interface.
public final class Probe extends Activity {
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
        for (int i = 0; i < 120; ++i) {
            Network net = cm.getActiveNetwork();
            NetworkCapabilities caps = net == null ? null : cm.getNetworkCapabilities(net);
            LinkProperties props = net == null ? null : cm.getLinkProperties(net);
            if (caps == null || !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) || props == null ||
                !props.getLinkAddresses().stream().anyMatch(a -> "10.23.0.1".equals(a.getAddress().getHostAddress()))) {
                Thread.sleep(250);
                continue;
            }
            try (DatagramSocket socket = new DatagramSocket()) {
                net.bindSocket(socket);
                socket.connect(InetAddress.getByName("10.23.0.2"), 10987);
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
        throw new IllegalStateException("no VPN with the assigned address");
    }

    private void runProbe() {
        VpnManager vpn = getSystemService(VpnManager.class);
        try {
            for (int round = 1; round <= 2; round++) {
                vpn.startProvisionedVpnProfileSession();
                checkTunnel();
                Log.i(TAG, "UDP challenge round " + round + " passed");
                vpn.stopProvisionedVpnProfile();
                Thread.sleep(1500);
            }
            Log.i(TAG, "PASS Android platform IKEv2, ESP and reconnect");
        } catch (Exception e) {
            Log.e(TAG, "FAIL Android platform IKEv2", e);
        } finally {
            vpn.deleteProvisionedVpnProfile();
            finish();
        }
    }

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        VpnManager vpn = getSystemService(VpnManager.class);
        try (java.io.InputStream secret = getAssets().open("alice.psk")) {
            Intent consent = vpn.provisionVpnProfile(profile(secret.readAllBytes()));
            if (consent == null) {
                new Thread(this::runProbe).start();
            } else {
                startActivityForResult(consent, 1);
                Log.i(TAG, "Waiting for VPN consent");
            }
        } catch (Exception e) {
            Log.e(TAG, "FAIL Android profile setup", e);
            finish();
        }
    }

    @Override protected void onActivityResult(int request, int result, Intent data) {
        super.onActivityResult(request, result, data);
        if (request == 1 && result == RESULT_OK) {
            new Thread(this::runProbe).start();
        } else {
            Log.e(TAG, "FAIL Android VPN consent");
            finish();
        }
    }
}
