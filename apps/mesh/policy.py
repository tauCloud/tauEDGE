"""Validated node topology and durable high-water marks for tauEDGE distribution."""
import hashlib
import ipaddress
import json
import os
import re
import sqlite3
import ssl
import time
import tomllib


def require(condition, message="denied"):
    if not condition:
        raise ValueError(message)


def number(value, stop=2**63):
    require(type(value) is int and 0 < value < stop, "invalid integer")
    return value


def label(value):
    require(isinstance(value, str) and re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,63}", value), "invalid name")
    return value


def fields(table, required, extra=""):
    require(type(table) is dict and set(required.split()) <= table.keys() <= set((required + " " + extra).split()),
            "unknown or missing setting")


def sequence(items, limit=256):
    require(type(items) is list and 0 < len(items) <= limit, "invalid list")
    return items


def scope(table):
    return tuple(label(table[k]) for k in ("tenant", "kind", "resource"))


def digest(data):
    return hashlib.sha256(data).hexdigest()


def pins(table):
    for pin in sequence(table["pins"], 2):
        require(isinstance(pin, str) and re.fullmatch("[0-9a-f]{64}", pin), "invalid certificate fingerprint")
        yield pin


def contexts(root, settings, server=False):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER if server else ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.set_alpn_protocols(["tau-edge/1"])
    if not server:
        # The verified leaf must additionally match a locally paired certificate.
        ctx.check_hostname = False
    else:
        ctx.num_tickets = 0
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_verify_locations(cafile=root / settings["ca"])
    ctx.load_cert_chain(root / settings["cert"], root / settings["key"], password="")
    return ctx


def uid(value):
    require(type(value) is int and 0 <= value < 2**32 - 1, "invalid local uid")
    return value


def channel(root, config):
    require(os.name == "posix", "local streams unavailable")
    program = (root / config["program"]).resolve(strict=True)
    socket = root / config["socket"]
    require(program.is_file() and os.access(program, os.X_OK), "missing tauedge program")
    require(socket.name not in ("", ".", "..") and socket.is_absolute(), "invalid local socket")
    require(not socket.parent.stat().st_mode & 0o022, "local directory must not be writable by other users")
    return program, socket


class Policy:
    def __init__(self, filename):
        self.root = filename.parent
        raw = filename.read_bytes()
        require(len(raw) <= 1024**2)
        cfg = tomllib.loads(raw.decode())
        fields(cfg, "node revision listen port cert key ca", "peer service grant local")
        self.local = None
        self.uids = {}
        if "local" in cfg:
            fields(cfg["local"], "program socket")
            self.local = channel(self.root, cfg["local"])
        self.name = label(cfg["node"])
        self.revision = number(cfg["revision"])
        self.listen = (str(ipaddress.ip_address(cfg["listen"])), number(cfg["port"], 65536))
        self.client = contexts(self.root, cfg)
        self.server = contexts(self.root, cfg, True)
        self.fingerprint = digest(raw + bytes.fromhex(digest((self.root / cfg["ca"]).read_bytes()))
                                  + bytes.fromhex(digest((self.root / cfg["cert"]).read_bytes())))
        self.identities, self.peers, self.services, self.grants, self.origins = {}, {}, {}, {}, {}
        local_pin = digest(ssl.PEM_cert_to_DER_cert(
            (self.root / cfg["cert"]).read_text().split("-----END CERTIFICATE-----", 1)[0] + "-----END CERTIFICATE-----"))
        seen_ports = {self.listen[1]}
        for role in ("peer", "service"):
            entries = cfg.get(role, [])
            require(type(entries) is list and len(entries) <= 256)
            for entry in entries:
                name = label(entry["id"])
                require(name not in {*self.peers, *self.services, self.name}, "duplicate principal")
                if role == "service" and "uid" in entry:
                    owner = uid(entry["uid"])
                    require(self.local and "pins" not in entry and owner not in self.uids, "ambiguous local identity")
                    self.uids[owner] = name
                else:
                    for pin in pins(entry):
                        require(pin != local_pin and pin not in self.identities, "shared identity")
                        self.identities[pin] = (role, name)
                if role == "peer":
                    fields(entry, "id pins host port")
                    require(type(entry["host"]) is str and 0 < len(entry["host"]) <= 253)
                    number(entry["port"], 65536)
                    self.peers[name] = entry
                    continue
                fields(entry, "id tenant kind resource", "uid pins file target bind routes delivery")
                key = scope(entry)
                require(key[1] in ("site", "port", "exit", "vnet"))
                self.services[name] = entry
                if "bind" in entry:
                    require(not {"file", "target", "delivery"}.intersection(entry))
                    require(number(entry["bind"], 65536) not in seen_ports)
                    seen_ports.add(entry["bind"])
                    sequence(entry["routes"], 8)
                else:
                    require(key not in self.origins and "routes" not in entry)
                    self.origins[key] = name
                    if key[1] == "site":
                        require("target" not in entry and type(entry["file"]) is str)
                    else:
                        require("file" not in entry)
                        number(entry["target"], 65536)
                    if "delivery" in entry:
                        d = entry["delivery"]
                        fields(d, "config bin_dir directory program instance")
                        require(key[1] != "site" and all(isinstance(v, str) and v for v in d.values()))
                        require(d["program"] in (("port-server", "port-client") if key[1] == "port" else ("wave",)))
                        label(d["instance"])
        require(not self.local or self.uids, "no local principals")
        for service in self.services.values():
            require(service.get("target") not in seen_ports, "recursive local target")
        routes = cfg.get("grant", [])
        require(type(routes) is list and len(routes) <= 1024)
        networks = {}
        for grant in routes:
            fields(grant, "id tenant kind resource path expires actions", "parent source_net destination_net")
            name, key = label(grant["id"]), scope(grant)
            require(name not in self.grants)
            path = [label(n) for n in sequence(grant["path"], 5)]
            require(2 <= len(path) == len(set(path)) and self.name in path, "invalid or cyclic path")
            i = path.index(self.name)
            require(i == 0 or path[i-1] in self.peers, "unpaired caller")
            require(i == len(path)-1 or path[i+1] in self.peers, "unpaired recipient")
            require(i != len(path)-1 or key in self.origins, "unknown origin")
            number(grant["expires"])
            actions = set(sequence(grant["actions"], 6))
            allowed = {"monitor", "read", "invalidate"} if key[1] == "site" else {"monitor", "connect", "write"}
            require(key[1] in ("site", "port", "vnet", "exit") and actions <= allowed)
            if key[1] == "vnet":
                src, dst = (ipaddress.ip_network(grant[k]) for k in ("source_net", "destination_net"))
                require(src.prefixlen and dst.prefixlen and src.version == dst.version and not src.overlaps(dst), "overlapping VNet")
                for address, owner in ((src, path[0]), (dst, path[-1])):
                    group = networks.setdefault(key[0], {})
                    require(all(not address.overlaps(other) or (address == other and owner == node)
                                for other, node in group.items()), "ambiguous VNet owner")
                    group[address] = owner
            else:
                require(not {"source_net", "destination_net"}.intersection(grant))
            if len(path) > 2:
                require(key[1] == "site" and actions <= {"read", "monitor"}, "only site reads can be delegated")
                label(grant["parent"])
            else:
                require("parent" not in grant)
            self.grants[name] = grant
        # Every forwarding hop and the origin must also hold the parent permission.
        for grant in routes:
            if "parent" in grant and grant["path"][0] != self.name:
                parent = self.grants[grant["parent"]]
                require(parent["path"] == grant["path"][1:] and scope(parent) == scope(grant)
                        and set(grant["actions"]) <= set(parent["actions"])
                        and grant["expires"] <= parent["expires"], "invalid delegation")
        for service in self.services.values():
            for route in service.get("routes", []):
                grant = self.grants[label(route)]
                require(grant["path"][0] == self.name and scope(grant) == scope(service), "wrong tenant or route")

    def authorize(self, caller, name, action, descriptor):
        grant = self.grants[label(name)]
        i = grant["path"].index(self.name)
        expected = grant["path"][i-1] if i else self.name
        require(caller == expected and action in grant["actions"] and grant["expires"] > time.time())
        require(descriptor == self.descriptor(grant))
        return grant, i

    @staticmethod
    def descriptor(grant):
        # Match the complete path and resource at both ends, even when IDs are reused.
        return {k: v for k, v in grant.items() if k not in ("actions", "expires")}


class Store:
    def __init__(self, path, policy):
        self.db = sqlite3.connect(path, timeout=1)
        # A second process with another listener must not advance the epoch
        # while the original instance still serves grants from memory.
        self.db.execute("PRAGMA locking_mode=EXCLUSIVE")
        self.db.execute("CREATE TABLE IF NOT EXISTS state (key TEXT PRIMARY KEY, rev INTEGER, value TEXT)")
        self.epoch = policy.revision
        self.update("policy", self.epoch, [policy.name, policy.fingerprint])

    def get(self, key):
        row = self.db.execute("SELECT rev,value FROM state WHERE key=?", (key,)).fetchone()
        return (row[0], json.loads(row[1])) if row else (0, None)

    def update(self, key, revision, value):
        number(revision)
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            rev, old = self.get(key)
            require(revision > rev or (revision == rev and old == value), "stale or conflicting revision")
            if revision > rev:
                self.db.execute("INSERT OR REPLACE INTO state VALUES(?,?,?)", (key, revision, json.dumps(value)))
        return revision > rev

    def lease(self, name):
        rev, data = self.get("lease/" + name)
        require(data and data[0] == self.epoch and data[1] > time.time(), "inactive lease")
        return rev, data[1]
