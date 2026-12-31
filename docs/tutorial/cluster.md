# Publish and roll back configuration

[简体中文](cluster.zh-CN.md) · [Documentation](../README.md)

Once you run several gateways, logging in to each one to edit a file is slow and easy to get wrong. With `tauedge cluster` you publish in one place. Each gateway fetches the file, checks it, applies it and reports back.

This page uses one gateway called `west`. You move its traffic from an old service to a new one, publish a broken file to see what happens, and then roll back.

![The watcher asks three centers, installs the file once two answers match, and reports a receipt after the gateway applies it.](../diagrams/cluster.svg)

The diagram has three centers, as you would run in production, where one can be offline and publishing still works. The local version runs a single center and is otherwise the same. You need six terminals:

| Terminal | Runs | Role |
|---|---|---|
| A | `cluster serve` | The configuration center |
| B | `cluster watch` | The sync agent on `west` |
| C | `tauedge run` | The gateway on `west` |
| D, E | `http.server` | The old service on 8080 and the new one on 8081 |
| F | `cluster status`, curl | Editing, publishing and checking |

Set `EDGE` in A, B, C and F as described in [Get the program](build.md).

## Prepare services and certificates

In terminal F, create two pages with different content so you can tell where traffic goes:

```sh
mkdir -p build/lab/old build/lab/new
echo old > build/lab/old/index.html
echo new > build/lab/new/index.html
```

Start them in terminals D and E:

```sh
python3 -m http.server 8080 --bind 127.0.0.1 --directory build/lab/old
```

```sh
python3 -m http.server 8081 --bind 127.0.0.1 --directory build/lab/new
```

The center and the gateway identify each other by certificate. Create a test CA and two certificates in terminal F:

```sh
mkdir -p build/lab/center build/lab/west/managed
cd build/lab
openssl req -x509 -newkey rsa:2048 -nodes -days 7 -subj /CN=lab-ca -keyout ca.key -out ca.pem
printf 'subjectAltName=DNS:localhost\nextendedKeyUsage=serverAuth,clientAuth\n' > leaf.ext
for name in a west; do
  openssl req -newkey rsa:2048 -nodes -subj "/CN=$name" -keyout "$name.key" -out "$name.csr"
  openssl x509 -req -in "$name.csr" -CA ca.pem -CAkey ca.key -CAcreateserial -days 7 -extfile leaf.ext -out "$name.pem"
done
cp ca.pem a.pem west.pem a.key center/
cp ca.pem a.pem west.pem west.key west/
cd ../..
```

`center/` and `west/` stand for two machines, and each keeps its own private key.

## Start the center

`build/lab/center/center.toml`:

```toml
cluster = "demo"
node = "a"
ca = "ca.pem"
certificate = "a.pem"
key = "a.key"
bind = "127.0.0.1"

[[centers]]
id = "a"
host = "127.0.0.1"
port = 9443
server_name = "localhost"
certificate = "a.pem"

[[publish]]
node = "west"
certificate = "west.pem"
source = "west.snapshot"
```

`build/lab/center/west.snapshot` is the complete configuration for `west`. Its first line names the cluster, the node and the revision.

```toml
# tauedge demo west 1
[node]
id = "west"
services = ["gateway"]

[[inbound]]
tag = "web"
type = "tcp"
listen = "127.0.0.1:18080"
target = "127.0.0.1:8080"
```

Start it in terminal A:

```sh
"$EDGE" cluster check -c build/lab/center/center.toml
"$EDGE" cluster serve -c build/lab/center/center.toml
```

## Let west follow the center

`build/lab/west/branch.toml`:

```toml
cluster = "demo"
node = "west"
ca = "ca.pem"
certificate = "west.pem"
key = "west.key"
output = "managed/west.managed.toml"

[[centers]]
id = "a"
host = "127.0.0.1"
port = 9443
server_name = "localhost"
certificate = "a.pem"
```

In terminal B, sync once to fetch the configuration and then keep the agent running. The first command should print `installed 1 a`.

```sh
"$EDGE" cluster sync -c build/lab/west/branch.toml
"$EDGE" cluster watch -c build/lab/west/branch.toml
```

Start the gateway in terminal C with the fetched file:

```sh
"$EDGE" run -c build/lab/west/managed/west.managed.toml
```

Request it from terminal F. It returns `old`.

```sh
curl --noproxy '*' -sS http://127.0.0.1:18080/
```

## Publish revision 2

Do not edit the live file directly, because the center might read it half-written. Work on a copy in terminal F:

```sh
cp build/lab/center/west.snapshot build/lab/center/next.snapshot
```

Change two lines, raising the revision and pointing the target at 8081:

```text
# tauedge demo west 2
target = "127.0.0.1:8081"
```

Replace the live file and it is published:

```sh
mv build/lab/center/next.snapshot build/lab/center/west.snapshot
```

See how `west` is doing:

```sh
"$EDGE" cluster status -c build/lab/center/center.toml
```

Once it shows `"revision":2` and `"applied":true`, a request to 18080 returns `new`.

`installed` only means the file is on disk at `west`. `applied` means the gateway is using it. Whether the new service works is something only a real request can tell you. Open connections may still point at the old service, so test with a new one.

## A bad release and a rollback

Publish revision 3 the same way, but misspell `type = "tcp"` as `type = "tpc"`.

- The center shows `"revision":3` with `installed` and `applied` both `false`.
- Terminal B reports `sync failed: invalid managed gateway or forbidden local controls`.
- 18080 still returns `new`.

The agent checks a file before installing it. The broken one never reached the gateway, so traffic was not interrupted.

To go back to the old service, publish the old content as **revision 4**: set `type` back to `"tcp"` and `target` to `"127.0.0.1:8080"`. Revisions only go up, so republishing revision 1 would have no effect. When `applied` turns `true`, 18080 returns `old` again.

For several centers, staged rollouts and certificate rotation, see the [cluster guide](../CLUSTER.md). When you are done with the practice files, delete them from the repository root:

```sh
rm -r build/lab
```
