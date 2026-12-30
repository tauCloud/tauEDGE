# 5. Publish and roll back configuration

[简体中文](05-cluster.zh-CN.md) · [Tutorial](README.md) · [← Previous](04-shared.md) · [Cluster guide](../CLUSTER.md)

By the end, you will publish a new configuration from a center, move the `west` gateway from an old service to a new one, then recover from a bad release with a rollback. You never edit files on `west`.

![The watcher asks three centers, installs the file once two answers match, and reports a receipt after the gateway applies it.](../diagrams/cluster.svg)

The diagram shows a production setup with three centers, which can still publish with one offline. This lesson runs center A only. The other steps are the same.

| Terminal | Runs | Role |
|---|---|---|
| A | `cluster serve` | The configuration center |
| B | `cluster watch` | The sync agent on `west` |
| C | `tauedge run` | The gateway on `west` |
| D, E | `http.server` | The old service on 8080 and the new one on 8081 |
| F | `cluster status`, curl | Editing, publishing and checking |

Set `EDGE` in A, B, C and F as described in [setup](build.md).

## 1. Prepare services and certificates

In terminal F, create two pages with different content so you can see where traffic goes.

```sh
mkdir -p build/lab/old build/lab/new
echo old > build/lab/old/index.html
echo new > build/lab/new/index.html
```

Start them in terminals D and E.

```sh
python3 -m http.server 8080 --bind 127.0.0.1 --directory build/lab/old
```

```sh
python3 -m http.server 8081 --bind 127.0.0.1 --directory build/lab/new
```

The center and the branch authenticate each other with certificates. In terminal F, create a test CA and two certificates.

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

`center/` and `west/` each stand for one machine. Each private key stays in its own directory.

## 2. Start the center

Create `build/lab/center/center.toml`.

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

Create `build/lab/center/west.snapshot`. This is the complete gateway configuration for `west`. The first line holds the cluster, the node and the **revision**.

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

Start the center in terminal A.

```sh
"$EDGE" cluster check -c build/lab/center/center.toml
"$EDGE" cluster serve -c build/lab/center/center.toml
```

## 3. Start the branch

Create `build/lab/west/branch.toml`.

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

In terminal B, sync once to create the gateway configuration, then keep the sync agent running. The first command should print `installed 1 a`.

```sh
"$EDGE" cluster sync -c build/lab/west/branch.toml
"$EDGE" cluster watch -c build/lab/west/branch.toml
```

In terminal C, start the gateway with the file you just received.

```sh
"$EDGE" run -c build/lab/west/managed/west.managed.toml
```

Request the gateway from terminal F. It should return `old`.

```sh
curl --noproxy '*' -sS http://127.0.0.1:18080/
```

## 4. Publish a new revision

In terminal F, edit a copy of the snapshot so the center never reads a half-written file.

```sh
cp build/lab/center/west.snapshot build/lab/center/next.snapshot
```

Change two lines in `next.snapshot`: raise the revision and point the target at 8081.

```text
# tauedge demo west 2
target = "127.0.0.1:8081"
```

Replace the live file. That publishes it.

```sh
mv build/lab/center/next.snapshot build/lab/center/west.snapshot
```

Check what the center has heard back.

```sh
"$EDGE" cluster status -c build/lab/center/center.toml
```

Wait for `"revision":2` and `"applied":true`, then request 18080 again. It should return `new`.

- `installed` means the file is on disk at `west`.
- `applied` means the gateway is using it.
- Only the real request at the end tells you that the new service works.

## 5. Break it on purpose, then roll back

Publish again as in step 4. This time set the revision to 3 and misspell `type = "tcp"` as `type = "tpc"`.

| Where to look | What you see |
|---|---|
| Center status | `"revision":3`, with `installed` and `applied` both `false` |
| Terminal B | `sync failed: invalid managed gateway or forbidden local controls` |
| Request to 18080 | Still returns `new` |

The sync agent refuses to install an invalid file. The gateway stays on revision 2 and traffic is not interrupted.

Now roll back to the old service. Revisions only go up, so publish the old content as **revision 4**: set `type` back to `"tcp"` and `target` back to `"127.0.0.1:8080"`. Once `applied` is `true`, a request to 18080 should return `old`.

## Recap

- To publish, replace the snapshot with a higher revision. Rolling back works the same way.
- A release is done when both `applied` and a real request confirm it.
- Open connections may still use the old target, so check with a new connection.

For several centers, staged rollouts and key rotation, see the [cluster guide](../CLUSTER.md). Stop every terminal with Ctrl+C. When you no longer need the practice files, delete them from the repository root.

```sh
rm -r build/lab
```

[← Share a port with proxies](04-shared.md) · [Tutorial](README.md) · [Architecture →](../ARCHITECTURE.md)
