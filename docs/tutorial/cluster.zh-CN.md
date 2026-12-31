# 集中发布和回滚配置

[English](cluster.md) · [文档目录](../README.zh-CN.md)

网关多了以后，逐台登录改配置既慢又容易漏。`tauedge cluster` 可以在一个地方发布，每台网关自己取回、检查、应用，再报告结果。

这一页用一台名为 `west` 的网关演示：把流量从旧服务切到新服务，然后发布一份有错的配置，看看会发生什么，最后回滚。

![同步代理询问三个中心，两个答复一致后安装配置，网关应用后再上报回执。](../diagrams/cluster.zh-CN.svg)

图里有三个中心，是生产环境的部署，停掉一个仍能发布。本机演示只开一个中心，其他步骤完全一样。需要六个终端：

| 终端 | 运行 | 作用 |
|---|---|---|
| A | `cluster serve` | 配置中心 |
| B | `cluster watch` | `west` 上的同步代理 |
| C | `tauedge run` | `west` 上的网关 |
| D、E | `http.server` | 旧服务 8080、新服务 8081 |
| F | `cluster status`、curl | 编辑、发布和检查 |

A、B、C、F 都要设置 `EDGE`，见[准备程序](build.zh-CN.md)。

## 准备服务和证书

在终端 F 准备两个内容不同的页面，方便看出流量去了哪边：

```sh
mkdir -p build/lab/old build/lab/new
echo old > build/lab/old/index.html
echo new > build/lab/new/index.html
```

在终端 D 和 E 分别启动：

```sh
python3 -m http.server 8080 --bind 127.0.0.1 --directory build/lab/old
```

```sh
python3 -m http.server 8081 --bind 127.0.0.1 --directory build/lab/new
```

中心和网关靠证书互相确认身份。在终端 F 生成一个测试 CA 和两张证书：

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

`center/` 和 `west/` 代表两台机器，私钥各放各的。

## 启动中心

`build/lab/center/center.toml`：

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

`build/lab/center/west.snapshot` 是发给 `west` 的完整配置，第一行写明集群、节点和版本号：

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

在终端 A 启动：

```sh
"$EDGE" cluster check -c build/lab/center/center.toml
"$EDGE" cluster serve -c build/lab/center/center.toml
```

## 让 west 跟随中心

`build/lab/west/branch.toml`：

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

在终端 B 先同步一次，拿到配置后再持续运行。第一条命令应输出 `installed 1 a`。

```sh
"$EDGE" cluster sync -c build/lab/west/branch.toml
"$EDGE" cluster watch -c build/lab/west/branch.toml
```

在终端 C 用取回的文件启动网关：

```sh
"$EDGE" run -c build/lab/west/managed/west.managed.toml
```

在终端 F 访问，返回 `old`：

```sh
curl --noproxy '*' -sS http://127.0.0.1:18080/
```

## 发布版本 2

不要直接改正式文件，中心可能读到只写了一半的内容。在终端 F 先复制一份：

```sh
cp build/lab/center/west.snapshot build/lab/center/next.snapshot
```

改两行，版本号加一，目标换成 8081：

```text
# tauedge demo west 2
target = "127.0.0.1:8081"
```

替换正式文件，发布就完成了：

```sh
mv build/lab/center/next.snapshot build/lab/center/west.snapshot
```

看看 `west` 的情况：

```sh
"$EDGE" cluster status -c build/lab/center/center.toml
```

等到 `"revision":2` 且 `"applied":true`，再访问 18080 会返回 `new`。

`installed` 只说明文件已经写到 `west` 的磁盘，`applied` 才说明网关用上了。新服务本身是否正常，还是要靠一次实际请求确认。已经建立的连接可能还连着旧服务，测试时用新连接。

## 发布出错和回滚

用同样的办法发布版本 3，这次故意把 `type = "tcp"` 写成 `type = "tpc"`。

- 中心状态显示 `"revision":3`，`installed` 和 `applied` 都是 `false`。
- 终端 B 报 `sync failed: invalid managed gateway or forbidden local controls`。
- 访问 18080 仍然返回 `new`。

同步代理会先检查再安装，有错的配置到不了网关，所以业务没有中断。

要回到旧服务，把旧内容当作**版本 4** 发布：`type` 改回 `"tcp"`，`target` 改回 `"127.0.0.1:8080"`。版本号只能往上加，重新发布版本 1 不会生效。`applied` 变成 `true` 后，18080 又会返回 `old`。

多中心、分批上线和更换证书见[集群部署](../CLUSTER.zh-CN.md)。练习文件不需要了，可以在仓库根目录删掉：

```sh
rm -r build/lab
```
