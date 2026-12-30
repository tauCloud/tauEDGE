# 5. 集中发布和回滚配置

[English](05-cluster.md) · [教程目录](README.zh-CN.md) · [← 上一课](04-shared.zh-CN.md) · [集群部署指南](../CLUSTER.zh-CN.md)

完成后，你会在配置中心发布一份新配置，让 `west` 网关把流量从旧服务切到新服务，再处理一次错误发布并回滚。整个过程不用登录 `west` 修改文件。

![同步代理询问三个中心，两个答复一致后安装配置，网关应用后再上报回执。](../diagrams/cluster.zh-CN.svg)

图中是三个中心的生产部署，一个中心离线时仍能发布。本课只运行中心 A，其余步骤相同。

| 终端 | 运行 | 作用 |
|---|---|---|
| A | `cluster serve` | 配置中心 |
| B | `cluster watch` | `west` 的同步代理 |
| C | `tauedge run` | `west` 的网关 |
| D、E | `http.server` | 旧服务 8080、新服务 8081 |
| F | `cluster status`、curl | 编辑、发布和检查 |

A、B、C、F 都要先按[准备环境](build.zh-CN.md)设置 `EDGE`。

## 1. 准备服务和证书

在终端 F 建立两个内容不同的页面，方便看出流量到了哪里。

```sh
mkdir -p build/lab/old build/lab/new
echo old > build/lab/old/index.html
echo new > build/lab/new/index.html
```

分别在终端 D 和 E 启动。

```sh
python3 -m http.server 8080 --bind 127.0.0.1 --directory build/lab/old
```

```sh
python3 -m http.server 8081 --bind 127.0.0.1 --directory build/lab/new
```

中心和分节点用证书互相认证。在终端 F 生成一个测试 CA 和两张证书。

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

`center/` 和 `west/` 各代表一台机器，私钥只放在自己的目录里。

## 2. 启动中心

新建 `build/lab/center/center.toml`。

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

新建 `build/lab/center/west.snapshot`。这是发给 `west` 的完整网关配置，第一行是集群、节点和**版本号**。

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

在终端 A 启动中心。

```sh
"$EDGE" cluster check -c build/lab/center/center.toml
"$EDGE" cluster serve -c build/lab/center/center.toml
```

## 3. 启动分节点

新建 `build/lab/west/branch.toml`。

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

在终端 B 先同步一次，生成网关配置，再持续运行同步代理。第一条命令应输出 `installed 1 a`。

```sh
"$EDGE" cluster sync -c build/lab/west/branch.toml
"$EDGE" cluster watch -c build/lab/west/branch.toml
```

在终端 C 启动网关，使用刚刚生成的文件。

```sh
"$EDGE" run -c build/lab/west/managed/west.managed.toml
```

在终端 F 访问网关，应返回 `old`。

```sh
curl --noproxy '*' -sS http://127.0.0.1:18080/
```

## 4. 发布新版本

在终端 F 复制一份快照再修改，避免中心读到写了一半的文件。

```sh
cp build/lab/center/west.snapshot build/lab/center/next.snapshot
```

在 `next.snapshot` 中改两行：版本号加一，目标换成 8081。

```text
# tauedge demo west 2
target = "127.0.0.1:8081"
```

替换正式文件，即完成发布。

```sh
mv build/lab/center/next.snapshot build/lab/center/west.snapshot
```

查看中心收到的状态。

```sh
"$EDGE" cluster status -c build/lab/center/center.toml
```

等到 `"revision":2` 且 `"applied":true`，再访问一次 18080，应返回 `new`。

- `installed` 表示文件已写到 `west` 的磁盘。
- `applied` 表示网关已经用上这份配置。
- 新服务本身是否正常，只能靠最后的实际请求确认。

## 5. 故意改错，再回滚

按第 4 步再发布一次。这次把版本号改成 3，并把 `type = "tcp"` 错写成 `type = "tpc"`。

| 在哪里看 | 看到什么 |
|---|---|
| 中心状态 | `"revision":3`，`installed` 和 `applied` 都是 `false` |
| 终端 B | `sync failed: invalid managed gateway or forbidden local controls` |
| 访问 18080 | 仍然返回 `new` |

同步代理拒绝安装无效配置，网关继续使用版本 2，业务没有中断。

现在回滚到旧服务。版本号只能增加，所以把旧内容作为**版本 4** 发布：`type` 改回 `"tcp"`，`target` 改回 `"127.0.0.1:8080"`。`applied` 变为 `true` 后访问 18080，应返回 `old`。

## 小结

- 发布就是用更高的版本号替换快照，回滚也一样。
- 同时确认 `applied` 和实际请求，才算发布完成。
- 已经建立的连接可能仍在使用旧目标，检查时要新建连接。

多中心、分批上线和换钥见[集群部署指南](../CLUSTER.zh-CN.md)。在所有终端按 Ctrl+C 停止。不再需要练习文件时，在仓库根目录删除它们。

```sh
rm -r build/lab
```

[← 网站与代理共用端口](04-shared.zh-CN.md) · [教程目录](README.zh-CN.md) · [架构导读 →](../ARCHITECTURE.zh-CN.md)
