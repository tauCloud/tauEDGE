"""Join the two local REALITY endpoints for one probe. Never export raw debug logs."""
from pathlib import Path
import re
import sys
import time


DIAL = re.compile(
    r"reality_dial session=(?P<session>\d+) client_port=(?P<client_port>\d+) local_port=(?P<local_port>\d+) "
    r"phase=(?P<phase>tcp|tls|request|ready) result=(?P<result>ok|pending|timeout|cancelled|refused|reset|error|exception) "
    r"category=(?P<category>none|system|generic|other) code=(?P<code>-?\d+) timeout_ms=(?P<timeout_ms>\d+) "
    r"tcp_us=(?P<tcp_us>-?\d+) tls_us=(?P<tls_us>-?\d+) request_us=(?P<request_us>-?\d+) "
    r"elapsed_us=(?P<elapsed_us>\d+)$")
FAILURE = re.compile(r"tcp_failure session=(?P<session>\d+) phase=(?P<phase>connect|relay) code=(?P<code>-?\d+)$")
ACCEPT = re.compile(
    r"reality_accept peer_port=(?P<peer_port>\d+) phase=(?P<phase>tls|request|relay) "
    r"result=(?P<result>ok|no_session|rejected|error|exception) elapsed_us=(?P<elapsed_us>\d+) code=(?P<code>-?\d+)$")


def tcp_stats():
    if not sys.platform.startswith("linux"):
        return {}
    result = {}
    for filename, prefix in [("netstat", "TcpExt:"), ("snmp", "Tcp:")]:
        try:
            keys, values = [line.split() for line in Path("/proc/net", filename).read_text().splitlines()
                            if line.startswith(prefix)]
            result.update({k: int(v) for k, v in zip(keys, values) if k in
                           ("TCPAbortOnClose", "TCPAbortOnTimeout", "OutRsts", "RetransSegs", "AttemptFails")})
        except (OSError, ValueError):
            continue
    return result


def records(path, offset, pattern):
    # One failing probe must not drag a whole benchmark's logs into memory.
    with path.open("rb") as log:
        log.seek(max(offset, path.stat().st_size - 524288))
        for line in log.read(524288).decode(errors="replace").splitlines():
            match = pattern.search(line)
            if match:
                yield {k: int(v) if k not in ("phase", "result", "category") else v
                       for k, v in match.groupdict().items()}


class ProbeTrace:
    def __init__(self, paths):
        self.paths = paths
        self.offsets = {k: path.stat().st_size for k, path in paths.items()}
        self.before = tcp_stats()
        self.probe = {}

    def result(self, failed=False):
        after = tcp_stats()
        result = dict(probe=self.probe, namespace_tcp={k: after[k]-v for k, v in self.before.items() if k in after})
        if failed:
            # The peer can finish logging just after the client sees a reset.
            # This wait is outside the measured interval and never retries a request.
            time.sleep(.1)
        try:
            matching = [r for r in records(self.paths["edge"], self.offsets["edge"], DIAL)
                        if r["client_port"] == self.probe.get("local_port")]
            # Multiple stages for one dial are normal. Never attach another
            # session's result just because the kernel reused its client port.
            sessions = {r["session"] for r in matching}
            terminal = [r for r in matching if r["result"] != "pending"]
            if len(sessions) == 1 and len(terminal) <= 1:
                dial = terminal[0] if terminal else matching[-1]
                result["edge"] = dial
                if failed:
                    result["tcp_failure"] = [r for r in records(self.paths["edge"], self.offsets["edge"], FAILURE)
                                             if r["session"] == dial["session"]][:2]
                port = dial["local_port"]
                if port:
                    result["wave"] = [r for r in records(self.paths["wave"], self.offsets["wave"], ACCEPT)
                                      if r["peer_port"] == port][:4]
            else:
                result["join"] = "ambiguous" if matching else "unmatched"
        except OSError:
            result["join"] = "unavailable"
        return result
