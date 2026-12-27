"""EDGE distribution service. Local adapters own leases, peers receive no local paths."""
import asyncio
from collections import OrderedDict
from contextlib import AsyncExitStack, suppress
import ipaddress
import json
from pathlib import Path
import sys
import time

import local
from policy import Policy, Store, digest, fields, label, number, require, scope
from transport import MAX_OBJECT, TIMEOUT, close, identity, receive, relay, rpc, send

MAX_LEASE = 300


class Broker:
    def __init__(self, filename):
        self.policy = Policy(filename)
        self.database = filename.parent / "mesh.sqlite3"
        self.cache = OrderedDict()
        self.active = 0
        self.generation = dict.fromkeys(self.policy.services, 0)
        self.writing = set()

    def audit_keys(self, request):
        # Only log known operations and local IDs, never raw input from a control channel.
        action, route = request.get("action"), request.get("route")
        if action not in ("publish", "withdraw", "status", "discover", "monitor", "write", "read", "connect", "invalidate"):
            action = "-"
        if not isinstance(route, str) or route not in self.policy.grants:
            route = "-"
        return action, route

    def audit(self, decision, actor="-", action="-", route="-", reason="-"):
        grant = self.policy.grants.get(route, {})
        print(json.dumps(dict(epoch=self.policy.revision, at=int(time.time()), node=self.policy.name,
                              actor=actor, action=action, route=route, decision=decision, reason=reason,
                              tenant=grant.get("tenant"), resource=grant.get("resource"))), flush=True)

    def local(self, name, action, version, until):
        number(version)
        if action == "publish":
            require(time.time() < number(until) <= time.time() + MAX_LEASE)
        else:
            require(action == "withdraw" and until == 0)
        _, previous = self.state.get("lease/" + name)
        changed = self.state.update("lease/" + name, version, [self.policy.revision, until])
        # A withdraw followed by a new lease between two stream checks must
        # disconnect the previous generation. Ordinary renewals preserve it.
        if changed and (not until or not previous or previous[1] <= time.time()):
            self.generation[name] += 1
        return {"ok": True, "version": version, "until": until}

    async def commit(self, service, version):
        name = service["id"]
        require(name not in self.writing)
        self.writing.add(name)
        try:
            return await self.stage(service["delivery"], version)
        finally:
            self.writing.remove(name)

    async def stage(self, delivery, version):
        root = self.policy.root
        command = Path(__file__).resolve().parents[2] / "scripts" / "deliver_config.py"
        process = await asyncio.create_subprocess_exec(
            sys.executable, "-I", str(command), "-c", root / delivery["config"],
            "--directory", root / delivery["directory"], "--bin-dir", root / delivery["bin_dir"],
            "--service", delivery["program"], "--instance", delivery["instance"],
            "--revision", str(number(version)), stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL)
        try:
            require(await asyncio.wait_for(process.wait(), 6) == 0, "delivery rejected")
        finally:
            if process.returncode is None:
                process.kill()
                await process.wait()
        return {"ok": True, "version": version, "receipt": "validated-and-staged"}

    async def control(self, name, req):
        fields(req, "action", "version until route since")
        service = self.policy.services[name]
        action = label(req["action"])
        if action in ("publish", "withdraw"):
            return self.local(name, action, req["version"], req.get("until", 0))
        if action == "status":
            rev, data = self.state.get("lease/" + name)
            until = data[1] if data and data[0] == self.policy.revision else 0
            return {"ok": True, "version": rev, "until": until, "active": until > time.time()}
        self.state.lease(name)
        if "bind" not in service:
            if action == "write":
                return await self.commit(service, req["version"])
            require(action == "invalidate" and service["kind"] == "site")
            return self.invalidate(name, req["version"])
        if action == "discover":
            return await self.discover(service, req.get("since"))
        require(action in ("monitor", "write", "invalidate"))
        route = req["route"]
        require(route in service["routes"])
        result, _, _ = await self.dispatch(self.policy.name, self.request(route, action, req.get("version", 0)))
        if action == "monitor" and req.get("since") == result["stamp"]:
            return {"ok": True, "unchanged": True, "stamp": result["stamp"], "until": result["until"]}
        return result

    async def discover(self, service, since):
        # A caller only sees live routes for its own registered resource. The
        # snapshot is advisory. Each subsequent open checks the entire path.
        async def probe(route):
            try:
                async with asyncio.timeout(5):
                    status, _, _ = await self.dispatch(self.policy.name, self.request(route, "monitor"))
                return {"route": route, "until": status["until"], "stamp": status["stamp"]}
            except (ValueError, OSError, EOFError, KeyError, TimeoutError):
                return None

        results = await asyncio.gather(*(probe(route) for route in service["routes"]))
        _, expires = self.state.lease(service["id"])
        live = [x for x in results if x and x["until"] > time.time()]
        stamp = digest(json.dumps([self.policy.revision, service["id"], live]).encode())
        result = {"ok": True, "stamp": stamp, "until": min([expires] + [x["until"] for x in live])}
        if stamp == since:
            return dict(result, unchanged=True)
        return dict(result, routes=live)

    def invalidate(self, name, version):
        self.state.update("object/" + name, version, self.policy.revision)
        return {"ok": True, "version": version}

    def request(self, route, action, version=0):
        grant = self.policy.grants[route]
        return dict(route=route, action=action, descriptor=self.policy.descriptor(grant), version=version)

    async def origin(self, grant, req):
        name = self.policy.origins[scope(grant)]
        service = self.policy.services[name]
        rev, until = self.state.lease(name)
        generation = self.generation[name]
        action = req["action"]
        version = self.state.get("object/" + name)[0]
        info = dict(ok=True, until=min(until, grant["expires"]), version=rev, object_version=version)
        info["stamp"] = digest(json.dumps([self.policy.revision, rev, version]).encode())
        if action == "monitor":
            # The publisher renews the health lease. Check local static files too.
            if service["kind"] == "site":
                file = self.policy.root / service["file"]
                require(not file.is_symlink() and file.is_file() and 0 < file.stat().st_size <= MAX_OBJECT)
            return info, b"", None
        if action == "invalidate":
            return self.invalidate(name, req["version"]), b"", None
        if action == "write":
            return await self.commit(service, req["version"]), b"", None
        if action == "connect":
            connection = await asyncio.wait_for(asyncio.open_connection("127.0.0.1", service["target"]), 3)
            if self.generation[name] != generation:
                connection[1].close()
                raise ValueError("lease replaced")
            return info, b"", connection
        require(action == "read")
        path = self.policy.root / service["file"]
        def read_asset():
            require(not path.is_symlink() and path.is_file())
            with path.open("rb") as stream:
                return stream.read(MAX_OBJECT + 1)
        body = await asyncio.to_thread(read_asset)
        require(0 < len(body) <= MAX_OBJECT)
        require(self.generation[name] == generation and self.state.get("object/" + name)[0] == version)
        self.state.lease(name)
        info["hash"] = digest(body)
        info["tag"] = digest((info["stamp"] + info["hash"]).encode())
        if req.get("tag") == info["tag"]:
            body = b""
        return dict(info, size=len(body)), body, None

    async def dispatch(self, caller, req):
        fields(req, "route action descriptor version", "tag")
        route, action = label(req["route"]), label(req["action"])
        grant, i = self.policy.authorize(caller, route, action, req["descriptor"])
        path = grant["path"]
        self.audit("allow", caller, action, route)
        if i == len(path)-1:
            result, body, stream = await self.origin(grant, req)
        else:
            # Revalidate every hit at the origin through the full grant chain. Keep a
            # strong reference to this exact generation through concurrent eviction.
            cached = self.cache.get(route) if action == "read" else None
            query = self.request(route, action, req["version"])
            if cached:
                query["tag"] = cached[0]
            result, body, stream = await rpc(self.policy.client, self.policy.peers[path[i+1]], query)
            if action == "read":
                if not body:
                    require(cached and result["tag"] == cached[0] and digest(cached[1]) == result["hash"])
                    body = cached[1]
                    self.audit("hit", caller, action, route)
                self.cache[route] = result["tag"], body
                self.cache.move_to_end(route)
                if len(self.cache) > 32:
                    self.cache.popitem(last=False)
                if req.get("tag") == result["tag"]:
                    body = b""
                result["size"] = len(body)
        try:
            if "until" in result:
                result["until"] = min(result["until"], grant["expires"])
                require(result["until"] > time.time())
            require(grant["expires"] > time.time())
            return result, body, stream
        except BaseException:
            if stream:
                stream[1].transport.abort()
            raise

    async def peer(self, reader, writer):
        actor = action = route = "-"
        stream = None
        started = False
        try:
            role, actor = self.policy.identities[identity(writer)]
            req = await receive(reader)
            action, route = self.audit_keys(req)
            if role == "service":
                require(ipaddress.ip_address(writer.get_extra_info("peername")[0]).is_loopback)
                result = await self.control(actor, req)
                self.audit("local", actor, action, route)
                await send(writer, result)
                return
            result, body, stream = await self.dispatch(actor, req)
            started = True
            if stream:
                grant = self.policy.grants[route]
                name = self.policy.origins[scope(grant)]
                generation = self.generation[name]
            await send(writer, result, body)
            if stream:
                await relay((reader, writer), stream, True, lambda: self.check_stream(name, grant, generation))
        except Exception as error:
            self.audit("deny", actor, action, route, type(error).__name__)
            if not started:
                with suppress(Exception):
                    await send(writer, {"ok": False})
        finally:
            if stream:
                stream[1].close()

    def check_stream(self, name, grant, generation):
        require(self.generation[name] == generation)
        require(grant["expires"] > time.time())
        self.state.lease(name)

    async def ingress(self, name, reader, writer):
        service = self.policy.services[name]
        site = service["kind"] == "site"
        action = "read" if site else "connect"
        if site:
            try:
                async with asyncio.timeout(4):
                    request = await reader.readuntil(b"\r\n\r\n")
                require(request.split(b"\r\n")[0] in (b"GET / HTTP/1.1", b"GET / HTTP/1.0"))
            except Exception:
                writer.write(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
                return
        for route in service["routes"]:
            stream = None
            try:
                self.state.lease(name)
                generation = self.generation[name]
                info, body, stream = await self.dispatch(self.policy.name, self.request(route, action))
                self.check_stream(name, self.policy.grants[route], generation)
            except Exception as error:
                if stream:
                    stream[1].close()
                self.audit("unavailable", name, action, route, type(error).__name__)
                continue
            # No replay once any bytes have been handed to the selected source.
            if site:
                writer.write(b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n"
                             b"Cache-Control: no-store\r\nConnection: close\r\nContent-Length: "
                             + str(len(body)).encode() + b"\r\n\r\n" + body)
                await asyncio.wait_for(writer.drain(), TIMEOUT)
            else:
                await relay((reader, writer), stream, False, lambda: self.check_stream(name, self.policy.grants[route], generation))
            return
        if site:
            writer.write(b"HTTP/1.1 503 Unavailable\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")

    def handler(self, name=None):
        async def handle(reader, writer):
            if self.active >= 256:
                writer.close()
                return
            self.active += 1
            try:
                if name:
                    await self.ingress(name, reader, writer)
                else:
                    await self.peer(reader, writer)
            except Exception as error:
                self.audit("closed", name or "-", reason=type(error).__name__)
            finally:
                self.active -= 1
                await close(writer)
        return handle

    async def run(self):
        async with AsyncExitStack() as stack:
            servers = [await stack.enter_async_context(await asyncio.start_server(
                self.handler(), *self.policy.listen, ssl=self.policy.server, ssl_handshake_timeout=4,
                ssl_shutdown_timeout=1, start_serving=False, limit=8192))]
            for name, service in self.policy.services.items():
                if "bind" in service:
                    servers.append(await stack.enter_async_context(await asyncio.start_server(
                        self.handler(name), "127.0.0.1", service["bind"], start_serving=False, limit=8192)))
            if self.policy.local:
                control = await stack.enter_async_context(local.listener(*self.policy.local))
            self.state = Store(self.database, self.policy)
            stack.callback(self.state.db.close)
            for listener in servers:
                await listener.start_serving()
            self.audit("ready")
            if self.policy.local:
                await local.serve(self, control)
            else:
                await asyncio.Future()
