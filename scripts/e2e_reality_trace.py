"""Check REALITY probe diagnostics on loopback without external peers or traffic shaping."""
import argparse
from pathlib import Path
import socket
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from bench_gateway import HOST, emit, gateway, listeners, origin, peer, ping, run
from reality_trace import ProbeTrace
sys.path.pop(0)


def check(args, root, targets):
    paths = {k: root / (k + ".log") for k in ("edge", "wave")}
    with gateway(args, root, "reality", targets, logs=paths) as (tcp, _):
        trace = ProbeTrace(paths)
        ping(tcp, trace=trace.probe)
        row = trace.result()
        dial = row["edge"]
        assert dial["phase"] == "ready" and dial["result"] == "ok"
        assert dial["session"] and dial["client_port"] == row["probe"]["local_port"]
        assert dial["tcp_us"] + dial["tls_us"] + dial["request_us"] == dial["elapsed_us"]
        assert any(event["peer_port"] == dial["local_port"] and event["result"] == "ok"
                   for event in row["wave"])
        emit(**row)

    # An unused loopback port refuses TCP. A listening socket with no responder
    # accepts the TCP handshake and stalls TLS. The two probes can see the same reset.
    with socket.socket() as stub:
        binds = listeners("reality")
        tcp, peer_port = binds.tcp, binds.proxy
        with peer(args.wave, root, "reality", peer_port, site_port=binds.site) as relay:
            config = f'''[node]
id = "diagnostics"
services = ["gateway"]
[log]
level = "debug"
[[inbound]]
tag = "tcp"
type = "tcp"
listen = "{HOST}:{tcp}"
target = "{HOST}:{targets[0]}"
''' + relay.outbound.replace("[outbound.tls]", 'connect_timeout = "500ms"\n[outbound.tls]')
            with run(args.edge, config, diagnostic_log=paths["edge"]):
                for phase, cause in [("tcp", "refused"), ("tls", "timeout")]:
                    if phase == "tls":
                        stub.bind((HOST, peer_port))
                        stub.listen(3)
                    trace = ProbeTrace(paths)
                    try:
                        ping(tcp, timeout=3, trace=trace.probe)
                    except (OSError, RuntimeError):
                        row = trace.result(failed=True)
                    else:
                        raise AssertionError("probe unexpectedly succeeded")
                    emit(**row)
                    dial = row["edge"]
                    assert dial["phase"] == phase and dial["result"] == cause
                    assert dial["code"] and dial["timeout_ms"] == 500 and dial["request_us"] == -1
                    assert dial["client_port"] == row["probe"]["local_port"]
                    assert (dial["tls_us"] >= 0) == (phase == "tls")
                    assert row["probe"]["phase"] in ("receive", "send")
                    assert row["tcp_failure"] == [dict(session=dial["session"], phase="connect", code=dial["code"])]
                trace = ProbeTrace(paths)
                try:
                    ping(tcp, timeout=.08, trace=trace.probe)
                except socket.timeout:
                    row = trace.result(failed=True)
                    emit(**row)
                    assert row["edge"]["phase"] == "tls" and row["edge"]["result"] == "pending"
                else:
                    raise AssertionError("short probe deadline did not fire")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--edge", type=Path, required=True)
    parser.add_argument("--wave", type=Path, required=True)
    with tempfile.TemporaryDirectory() as directory, origin() as endpoints:
        check(parser.parse_args(), Path(directory), endpoints)
