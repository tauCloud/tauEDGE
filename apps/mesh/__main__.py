"""Run an EDGE distribution node or its dedicated local service adapter."""
import argparse
import asyncio
import json
import os
import signal
import time
from pathlib import Path
import sys
import ssl
import tomllib

sys.path.insert(0, str(Path(__file__).resolve().parent))
from broker import Broker
from local import adapter
from policy import Policy, contexts, fields, number, pins
from transport import rpc
sys.path.pop(0)


async def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["check", "serve", "maintain", "status", "discover", "monitor", "publish",
                                           "withdraw", "write", "invalidate"])
    parser.add_argument("-c", "--config", type=Path, required=True)
    parser.add_argument("--pid", type=int, help="maintain a lease while this local process remains alive (POSIX)")
    parser.add_argument("--version", type=int)
    parser.add_argument("--until", type=int)
    parser.add_argument("--route")
    parser.add_argument("--since")
    args = parser.parse_args()
    path = args.config.resolve(strict=True)
    if args.command == "check":
        Policy(path)
        return
    if args.command == "serve":
        if os.name == "posix":
            task = asyncio.current_task()
            asyncio.get_running_loop().add_signal_handler(signal.SIGTERM, task.cancel)
        try:
            await Broker(path).run()
        except asyncio.CancelledError:
            pass
        return
    client = tomllib.loads(path.read_text(encoding="utf-8"))
    if "socket" in client:
        exchange = adapter(path.parent, client)
    else:
        fields(client, "cert key ca pins port")
        list(pins(client))
        number(client["port"], 65536)
        client["host"] = "127.0.0.1"
        context = contexts(path.parent, client)

        async def exchange(request):
            result, _, _ = await rpc(context, client, request)
            return result

    if args.command == "maintain":
        if os.name != "posix" or not args.pid or args.pid < 1:
            parser.error("maintain needs a positive local --pid on POSIX")
        stopped = asyncio.Event()
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGINT, signal.SIGTERM):
            loop.add_signal_handler(sig, stopped.set)
        status = await exchange(dict(action="status"))
        if status["active"]:
            sys.exit("another lease is active")
        version = status["version"]
        owned = False
        try:
            while not stopped.is_set():
                try:
                    os.kill(args.pid, 0)
                except ProcessLookupError:
                    break
                version += 1
                owned = False
                await exchange(dict(action="publish", version=version, until=int(time.time()) + 30))
                owned = True
                for _ in range(10):
                    try:
                        await asyncio.wait_for(stopped.wait(), 1)
                        break
                    except TimeoutError:
                        try:
                            os.kill(args.pid, 0)
                        except ProcessLookupError:
                            stopped.set()
                            break
        finally:
            if owned:
                await exchange(dict(action="withdraw", version=version + 1))
        return
    if args.pid is not None:
        parser.error("--pid is only valid for maintain")
    request = {k: v for k, v in vars(args).items() if v is not None and k not in ("config", "command")}
    result = await exchange(dict(request, action=args.command))
    print(json.dumps(result))


if __name__ == "__main__":
    os.umask(0o077)
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
    except ssl.SSLCertVerificationError as error:
        sys.exit("certificate validation failed (" + error.verify_message + ")")
    except Exception as error:
        sys.exit("mesh operation failed (" + type(error).__name__ + ")")
