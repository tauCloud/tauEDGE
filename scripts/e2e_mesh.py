"""Three independent EDGE nodes, PORT tunnel, WAVE proxy and two native WAVE VNet servers."""
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import shutil
import socket
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parents[1]
BIN = Path(sys.argv[1]).resolve()
MESH = [sys.executable, "-I", "-B", ROOT / "apps/mesh"]
sys.path.insert(0, str(ROOT / "scripts"))
sys.argv[1] = str(BIN / "tauwave")
from e2e_distribution import get, node
from e2e_tunnel import Echo, HOST, EXAMPLES, transfer, wait_ready
import e2e_vnet_mesh as vnet
sys.path.pop(0)


def cert(root, name):
    def run(*args):
        subprocess.run(["openssl", *args], cwd=root, check=True, capture_output=True)

    run("ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", name + ".key")
    base = ["req", "-new", "-key", name + ".key", "-subj", "/CN=" + name]
    if name == "ca":
        (root / "ca.cnf").write_text("[req]\ndistinguished_name=dn\nx509_extensions=root\n[dn]\n[root]\n"
                                     "basicConstraints=critical,CA:TRUE\nsubjectKeyIdentifier=hash\nkeyUsage=critical,keyCertSign,cRLSign\n")
        run(*base, "-x509", "-sha256", "-days", "1", "-config", "ca.cnf", "-out", "ca.pem")
    else:
        run(*base, "-out", "req")
        (root / "leaf.cnf").write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
                                       "authorityKeyIdentifier=keyid:always\nextendedKeyUsage=serverAuth,clientAuth\n")
        run("x509", "-req", "-in", "req", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial",
            "-sha256", "-days", "1", "-extfile", "leaf.cnf", "-out", name + ".pem")
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert((root / (name + ".pem")).read_text())).hexdigest()


def stop(p):
    if p.poll() is None:
        p.terminate()
    p.wait(timeout=6)


def start(stack, conf, valid=True):
    log = stack.enter_context(conf.with_suffix(".log").open("a"))
    p = subprocess.Popen([*MESH, "serve", "-c", conf], stdout=log, stderr=log)
    stack.callback(stop, p)
    if not valid:
        assert p.wait(timeout=5) != 0
        return
    deadline = time.monotonic() + 6
    while time.monotonic() < deadline:
        if p.poll() is not None:
            raise RuntimeError(conf.with_suffix(".log").read_text()[-512:])
        if '"ready"' in conf.with_suffix(".log").read_text():
            return p
        time.sleep(.04)
    raise RuntimeError("mesh startup timeout")


def ctl(root, actor, action, *args, success=True):
    proc = subprocess.run([*MESH, action, "-c", root / (actor + ".toml"), *map(str, args)],
                          timeout=12, capture_output=True)
    assert success == (proc.returncode == 0), (actor, action, proc.stderr)
    if success:
        return json.loads(proc.stdout)


def sockets():
    with ExitStack() as stack:
        ports = []
        for _ in range(20):
            s = stack.enter_context(socket.socket())
            s.bind((HOST, 0))
            ports.append(s.getsockname()[1])
        return iter(ports)


def main(root, stack):
    ports = sockets()
    nodes = {k: next(ports) for k in ("a", "b", "c")}
    kinds = ("site", "port", "vnet", "exit")
    identity = {name: cert(root, name) for name in ("ca", *nodes, "other", "rotated", "siteb",
                *(k + n for k in kinds for n in "ac"))}
    until = int(time.time()) + 240
    origin = {k: next(ports) for k in kinds}
    ingress = {k: next(ports) for k in kinds}
    (root / "asset").write_bytes(b"catalog")
    (root / "backup").write_bytes(b"backup")
    shutil.copytree(EXAMPLES / "tls", root / "tls")
    shutil.copyfile(EXAMPLES / "tunnel-server.toml", root / "port.toml")
    (root / "edge.toml").write_text((EXAMPLES / "gateway.toml").read_text() +
        '\n[[delivery]]\nservice="port-server"\ninstance="west"\nrevision=7\nsource="port.toml"\n')

    def credentials(name):
        return f'cert="{name}.pem"\nkey="{name}.key"\nca="ca.pem"\n'

    def agent(actor, n, pin=None):
        (root / (actor + ".toml")).write_text(credentials(actor) +
            f'pins=["{identity[pin or n]}"]\nport={nodes[n]}\n')

    def configure(n):
        home = root / n
        home.mkdir(mode=0o700)
        conf = home / "node.toml"
        for f in ("ca.pem", n + ".pem", n + ".key"):
            shutil.copyfile(root / f, home / f)
        config = credentials(n) + f'node="{n}"\nrevision=1\nlisten="127.0.0.1"\nport={nodes[n]}\n'
        if n == "b":
            config += f'[local]\nsocket="ctl"\nprogram={json.dumps(str(BIN / "tauedge"))}\n'
        for peer in nodes.keys() - {n}:
            config += f'[[peer]]\nid="{peer}"\nhost="{HOST}"\nport={nodes[peer]}\npins=["{identity[peer]}"]\n'
        for kind in kinds:
            if n == "b" and kind != "site":
                continue
            actor = kind+n
            resource = f'tenant="alice"\nkind="{kind}"\nresource="catalog"\n'
            config += f'[[service]]\nid="{actor}"\n' + resource
            if n == "b":
                config += f'uid={os.getuid()}\n'
                adapter = f'socket="b/ctl"\nprogram={json.dumps(str(BIN / "tauedge"))}\n'
                (root / "siteb.toml").write_text(adapter + f'server_uid={os.getuid()}\n')
                (root / "wrong.toml").write_text(adapter + f'server_uid={os.getuid()+1}\n')
            else:
                agent(actor, n)
                config += f'pins=["{identity[actor]}"]\n'
            if n == "b":
                config += 'file="../backup"\n'
            elif n == "a":
                config += 'file="../asset"\n' if kind == "site" else f'target={origin[kind]}\n'
                if kind == "port":
                    config += f'[service.delivery]\nconfig="../edge.toml"\nbin_dir={json.dumps(str(BIN))}\n'
                    config += 'directory=".."\nprogram="port-server"\ninstance="west"\n'
            else:
                routes = [kind, "backup"] if kind == "site" else [kind]
                config += f'bind={ingress[kind]}\nroutes={json.dumps(routes)}\n'
            if kind == "site":
                if n != "a":
                    config += '[[grant]]\nid="backup"\npath=["c","b"]\nactions=["read","monitor"]\n'
                    config += f'expires={until}\n' + resource
                if n != "c":
                    config += '[[grant]]\nid="parent"\npath=["b","a"]\nactions=["read","monitor"]\n'
                    config += f'expires={until+5}\n' + resource
                config += '[[grant]]\nid="site"\npath=["c","b","a"]\nparent="parent"\nactions=["read","monitor"]\n'
            else:
                actions = '["connect","monitor","write"]' if kind == "port" else '["connect","monitor"]'
                config += f'[[grant]]\nid="{kind}"\npath=["c","a"]\nactions={actions}\n'
            config += f'expires={until}\n' + resource
            if kind == "vnet":
                config += 'source_net="10.77.1.0/24"\ndestination_net="10.77.0.0/24"\n'
        conf.write_text(config)
        return conf

    files = {n: configure(n) for n in nodes}
    template = files["c"].read_text()
    for bad in (template.replace("10.77.1.", "10.77.0."), template.replace('"c","b","a"', '"c","b","c"'),
                template.replace('tenant="alice"', 'tenant="bob"', 1),
                template.replace('["read","monitor"]', '["read","write"]')):
        files["c"].write_text(bad)
        assert subprocess.run([*MESH, "check", "-c", files["c"]], capture_output=True).returncode
    files["c"].write_text(template)
    for n in ("a", "b"):
        original = files[n].read_text()
        for bad in (original.replace('id="parent"', 'id="missing"'),
                    original.replace(f'expires={until+5}', f'expires={until-1}'),
                    original.replace('actions=["read","monitor"]', 'actions=["monitor"]', 1)
                    if n == "a" else original.replace('parent="parent"', 'parent="backup"')):
            files[n].write_text(bad)
            assert subprocess.run([*MESH, "check", "-c", files[n]], capture_output=True).returncode
        files[n].write_text(original)
    original = files["b"].read_text()
    for ambiguous in (original.replace('uid=', f'pins=["{identity["siteb"]}"]\nuid='),
                      original.replace('[local]', '[unused]')):
        files["b"].write_text(ambiguous)
        assert subprocess.run([*MESH, "check", "-c", files["b"]], capture_output=True).returncode
    files["b"].write_text(original)
    running = {n: start(stack, conf) for n, conf in files.items()}
    ctl(root, "wrong", "status", success=False)
    assert not ctl(root, "siteb", "status")["active"]
    for actor in ("other", "rotated"):
        agent(actor, "a")
        ctl(root, actor, "status", success=False)
    agent("sitea", "a", "other")
    ctl(root, "sitea", "status", success=False)
    agent("sitea", "a")
    assert get(ingress["site"], "/")[0] == 503

    def publish(actor, rev=1, end=until, ok=True):
        ctl(root, actor, "publish", "--version", rev, "--until", end, success=ok)

    for kind in kinds:
        for n in "ac":
            publish(kind+n)
    publish("sitea")
    publish("sitea", end=until-1, ok=False)
    discovered = ctl(root, "sitec", "discover")
    assert [i["route"] for i in discovered["routes"]] == ["site"]
    assert ctl(root, "sitec", "discover", "--since", discovered["stamp"])["unchanged"]
    status = ctl(root, "sitec", "monitor", "--route", "site")
    assert ctl(root, "sitec", "monitor", "--route", "site", "--since", status["stamp"])["unchanged"]
    ctl(root, "sitec", "monitor", "--route", "port", success=False)
    ctl(root, "sitec", "write", "--route", "site", "--version", 7, success=False)
    ctl(root, "sitec", "invalidate", "--route", "site", "--version", 1, success=False)
    for _ in range(2):
        assert get(ingress["site"], "/")[:2] == (200, b"catalog")
    for n in "bc":
        assert '"hit"' in files[n].with_suffix(".log").read_text()
    ctl(root, "sitea", "invalidate", "--version", 3)
    ctl(root, "sitea", "invalidate", "--version", 2, success=False)
    assert ctl(root, "sitec", "monitor", "--route", "site")["stamp"] != status["stamp"]
    (root / "asset").write_bytes(b"updated")
    assert get(ingress["site"], "/")[:2] == (200, b"updated")
    ctl(root, "portc", "write", "--route", "port", "--version", 6, success=False)
    assert ctl(root, "portc", "write", "--route", "port", "--version", 7)["receipt"] == "validated-and-staged"
    assert (root / "tauedge-port-server-west.managed.toml").is_file()
    print("PASS paired identities, explicit delegation, lease deltas, cache validation, scoped delivery")
    echo = stack.enter_context(socketserver.ThreadingTCPServer((HOST, 0), Echo))
    echo.daemon_threads = True
    threading.Thread(target=echo.serve_forever, daemon=True).start()
    stack.callback(echo.shutdown)
    echo_port, local = echo.server_address[1], next(ports)
    services = []
    for role, target in (("server", origin["port"]), ("client", ingress["port"])):
        path = root / ("tunnel-" + role + ".toml")
        data = (EXAMPLES / path.name).read_text().replace(":18443", f":{target}")
        path.write_text(data.replace(":18081", f":{local}").replace(":8080", f":{echo_port}"))
        services.append(stack.enter_context(node(BIN / ("tauport-" + role), path)))
    wait_ready(local, services)
    transfer(local, 192 * 1024)
    wave = root / "wave.toml"
    wave.write_text((EXAMPLES / "proxy-access.toml").read_text().replace(":1080", f':{origin["exit"]}')
                    .replace("[8080]", f"[{echo_port}]"))
    stack.enter_context(node(BIN / "tauwave", wave))
    west = vnet.server(root, "west", origin["vnet"], {"alice": [20], "bob": [20]})
    east = vnet.server(root, "east", next(ports), {"alice": [21], "bob": [21]})
    east["subnet"] = "10.77.1.0/24"
    vnet.link(root, west, east, "alice", 21)
    east["links"][0]["port"] = ingress["vnet"]
    _, w = vnet.connect(stack, root, west)
    _, e = vnet.connect(stack, root, east)
    vnet.exchange(w["alice-20"], e["alice-21"])
    vnet.send(w["bob-20"], e["bob-21"], b"denied")
    vnet.heartbeat(e["bob-21"])
    with socket.create_connection((HOST, ingress["exit"]), timeout=5) as s:
        s.sendall(b"\x05\x01\x02")
        assert s.recv(2) == b"\x05\x02"
        s.sendall(b"\x01\x05alice\x12replace-before-use")
        assert s.recv(2) == b"\x01\x00"
        s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(HOST) + echo_port.to_bytes(2, "big"))
        assert s.recv(10)[1] == 0
        s.sendall(b"ok")
        assert s.recv(2) == b"ok"
        ctl(root, "exita", "withdraw", "--version", 2)
        assert s.recv(1) == b""
    print("PASS real PORT work streams, WAVE exit, VNet account isolation, established stream withdrawal")
    ctl(root, "sitea", "withdraw", "--version", 2)
    assert get(ingress["site"], "/")[0] == 503
    assert not ctl(root, "sitec", "discover", "--since", discovered["stamp"])["routes"]
    publish("siteb", end=int(time.time())+2)
    assert get(ingress["site"], "/")[:2] == (200, b"backup")
    time.sleep(2.1)
    assert get(ingress["site"], "/")[0] == 503
    watcher = subprocess.Popen([*MESH, "maintain", "-c", root / "siteb.toml", "--pid", str(os.getpid())])
    stack.callback(stop, watcher)
    deadline = time.monotonic() + 5
    while not ctl(root, "siteb", "status")["active"]:
        assert watcher.poll() is None and time.monotonic() < deadline
    assert get(ingress["site"], "/")[:2] == (200, b"backup")
    stop(watcher)
    assert not ctl(root, "siteb", "status")["active"]
    print("PASS source failover, lease expiry, service adapter renewal and explicit shutdown")
    stop(running["a"])
    assert get(ingress["site"], "/")[0] == 503
    files["a"].with_suffix(".log").write_text("")
    running["a"] = start(stack, files["a"])
    publish("sitea", ok=False)
    publish("sitea", 3)
    assert get(ingress["site"], "/")[0] == 200
    stop(running["a"])
    original = files["a"].read_text()
    files["a"].write_text(original.replace("revision=1", "revision=2").replace(identity["sitea"], identity["rotated"])
                          .replace('["read","monitor"]', '["monitor"]'))
    files["a"].with_suffix(".log").write_text("")
    running["a"] = start(stack, files["a"])
    ctl(root, "sitea", "status", success=False)
    publish("rotated", 4)
    assert get(ingress["site"], "/")[0] == 503
    assert ctl(root, "sitec", "monitor", "--route", "site")["version"] == 4
    stop(running["a"])
    files["a"].write_text(original)
    start(stack, files["a"], False)
    stop(running["b"])
    assert not (root / "b/ctl").exists()
    original_b = files["b"].read_text()
    files["b"].write_text(original_b.replace("revision=1", "revision=2")
                          .replace(f'uid={os.getuid()}', f'uid={os.getuid()+1}'))
    files["b"].with_suffix(".log").write_text("")
    other_uid = start(stack, files["b"])
    ctl(root, "siteb", "status", success=False)
    stop(other_uid)
    (root / "b/ctl").write_text("owned")
    start(stack, files["b"], False)
    assert (root / "b/ctl").read_text() == "owned"
    print("PASS PACE local control, mutual UID checks, socket cleanup and pre-existing path preservation")
    stop(running["c"])
    with socket.socket() as check:
        assert check.connect_ex((HOST, ingress["vnet"])) != 0
    print("PASS fail closed on outage, persistent revocation, rotation, rollback protection and no direct fallback")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(dir="/tmp") as tmp, ExitStack() as stack:
        try:
            main(Path(tmp), stack)
        except BaseException:
            for log in Path(tmp).rglob("*.log"):
                print(log.name, log.read_text(errors="replace")[-550:])
            raise
