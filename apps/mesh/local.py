"""Optional PACE local-stream transport for service control on Unix hosts."""
import asyncio
from contextlib import asynccontextmanager
import json

from policy import channel, fields, require, uid

PIPE = asyncio.subprocess.PIPE


def adapter(root, config):
    fields(config, "program socket server_uid")
    program, socket = channel(root, config)
    owner = str(uid(config["server_uid"]))

    async def exchange(request):
        process = await asyncio.create_subprocess_exec(program, "mesh-call", socket, owner, stdin=PIPE, stdout=PIPE)
        try:
            data = json.dumps(request).encode() + b"\n"
            response, _ = await asyncio.wait_for(process.communicate(data), 12)
            require(process.returncode == 0)
            result = json.loads(response)
            require(result.get("ok") is True)
            return result
        finally:
            if process.returncode is None:
                process.kill()
                await process.wait()

    return exchange


@asynccontextmanager
async def listener(program, socket):
    # The helper owns the pathname and passes kernel credentials via a private pipe.
    child = await asyncio.create_subprocess_exec(program, "mesh-listen", socket, stdin=PIPE, stdout=PIPE,
                                                 limit=16384, start_new_session=True)
    try:
        require(await asyncio.wait_for(child.stdout.readline(), 5) == b"ready\n", "local listener failed")
        yield child
    finally:
        child.stdin.close()
        try:
            await asyncio.wait_for(child.wait(), 4)
        except TimeoutError:
            child.kill()
            await child.wait()


async def serve(broker, child):
    while line := await child.stdout.readline():
        actor = action = route = "-"
        try:
            principal, data = line.split(b" ", 1)
            actor = broker.policy.uids[int(principal)]
            request = json.loads(data)
            action, route = broker.audit_keys(request)
            async with asyncio.timeout(8):
                result = await broker.control(actor, request)
            broker.audit("local", actor, action, route)
        except Exception as error:
            broker.audit("deny", actor, action, route, type(error).__name__)
            result = {"ok": False}
        child.stdin.write(json.dumps(result, separators=(",", ":")).encode() + b"\n")
        await child.stdin.drain()
    raise RuntimeError("local listener stopped")
