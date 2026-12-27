"""One authenticated operation per TLS connection. No ambient pool or session identity."""
import asyncio
from contextlib import suppress
import json
import struct

from policy import digest, require

MAX_OBJECT = 1024 * 1024
MAX_FRAME = 65536
TIMEOUT = 8


async def receive(reader):
    async with asyncio.timeout(TIMEOUT):
        line = await reader.readuntil(b"\n")
        require(len(line) <= 8192)
        value = json.loads(line)
        require(isinstance(value, dict))
        return value


async def send(writer, value, body=b""):
    writer.write(json.dumps(value, separators=(",", ":")).encode() + b"\n" + body)
    async with asyncio.timeout(TIMEOUT):
        await writer.drain()


def identity(writer):
    tls = writer.get_extra_info("ssl_object")
    require(tls and tls.selected_alpn_protocol() == "tau-edge/1")
    return digest(tls.getpeercert(binary_form=True))


async def close(writer):
    writer.close()
    with suppress(OSError, TimeoutError):
        await asyncio.wait_for(writer.wait_closed(), 1)


async def rpc(context, peer, request):
    async with asyncio.timeout(TIMEOUT):
        reader, writer = await asyncio.open_connection(peer["host"], peer["port"], ssl=context,
                                                       ssl_handshake_timeout=4, ssl_shutdown_timeout=1)
        try:
            require(identity(writer) in peer["pins"], "unpaired server")
            await send(writer, request)
            result = await receive(reader)
            require(result.get("ok") is True, "remote rejected request")
            if request["action"] == "connect":
                return result, b"", (reader, writer)
            length = result.get("size", 0)
            require(type(length) is int and 0 <= length <= MAX_OBJECT)
            data = await reader.readexactly(length)
            if length:
                require(digest(data) == result["hash"])
        except BaseException:
            writer.transport.abort()
            raise
        await close(writer)
        return result, data, None


async def pump(source, target, decode, encode):
    # A zero-length frame represents one TCP FIN. TLS close_notify closes both ways.
    while True:
        if decode:
            size, = struct.unpack("!I", await source.readexactly(4))
            require(size <= MAX_FRAME)
            block = await source.readexactly(size)
        else:
            block = await source.read(MAX_FRAME)
        if encode:
            target.write(struct.pack("!I", len(block)))
        if block:
            target.write(block)
        elif not encode:
            target.write_eof()
        async with asyncio.timeout(30):
            await target.drain()
        if not block:
            return


async def relay(incoming, outgoing, as_server, validate):
    async def guard():
        while True:
            validate()
            await asyncio.sleep(.25)

    try:
        async with asyncio.TaskGroup() as group:
            monitor = group.create_task(guard())
            a = group.create_task(pump(incoming[0], outgoing[1], as_server, not as_server))
            b = group.create_task(pump(outgoing[0], incoming[1], not as_server, as_server))
            await a
            await b
            monitor.cancel()
    finally:
        await close(outgoing[1])
