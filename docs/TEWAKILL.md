# tewakill

主机端上传器。安装持久化、启动 dropbear、卸载自启。

```
tewakill install   安装
tewakill uninstall 卸载
```

## 构建

```sh
make                 # x86-64
make tewakill-arm64  # arm64
make tewakill-armv7  # armv7l
```

工具链默认在 `toolchain/`，可用 `TC_ROOT` 覆盖。

## 用法

```sh
./tewakill install
./tewakill uninstall
./tewakill install 10.0.0.1
```

默认目标 `192.168.1.1`。先提示管理密码，利用顺序：

```text
password -> 8080 login/RCE -> LuCI -> telnet 23
```

8080 用 `useradmin` + 管理密码登录，建立按来源 IP 绑定的会话，再调
`/createNewFolder.json` 的 `directoryname` 命令注入，在宿主以 root 执行。
8080 不可用再用同一个密码走 LuCI；LuCI 也失败才回退 telnet（默认
`telnetuser/telnetuser`，可用 `ONT_USER`/`ONT_PASS` 覆盖）。
安装后 dropbear 的密码由设备 `/data/psi` 里的 `<UserPassword>` 决定。

常用选项：

```text
-P, --password PASS    device admin password (8080 + LuCI)
-p, --port PORT        local serve port (default random)
    --http-port PORT    target admin port (default 80)
    --vendor-port PORT  target vendor httpd port (default 8080)
-l, --listen IP        local bind IP
-a, --advertise IP     IP the target connects to
-t, --timeout SEC      server timeout (default 120)
-T, --token TOKEN      skip LuCI login token scraping
-C, --cookie VALUE     sysauth cookie (with -T)
    --no-8080          skip the vendor 8080 RCE
    --no-probe         skip the LuCI injection probe
-n, --dry-run          print commands only
-v, --verbose
```

## install

三条路径，按优先级：

1. **8080 vendor RCE**：用管理密码登录 8080，再以宿主 root 执行命令。
   起本地 HTTP 服务，把 bundle 拉到 `/tmp/tk`，运行 `install-host.sh`，
   直接写 overlay 并启动 su。
2. **LuCI admin RCE**：登录取 token，探测注入字段，把内嵌 bundle 拉到
   `/tmp/t`，在 SAF 容器内写 overlay，安装 `/etc/rc.local`，再经
   `boot.sh` 逃逸到宿主启动 daemon。
3. **telnet**：起一次性 TCP 服务，让目标用 `busybox nc` 把 bundle 拉到
   `/var/tmp/tk`（不可写时退回 `/var/tk`），再用已经存在的 setuid
   `su` 安装。没有 setuid `su` 时，临时副本走一次 CVE 起 daemon。

8080 注入细节见 [HTTPD-8080-RCE.md](HTTPD-8080-RCE.md)。

bundle 内嵌，不依赖外部文件。`/data` 只放 `/data/su` symlink 和
`/data/dropbear_ed25519_host_key`，不放二进制和日志。安装同时清理厂商遥测进程，包括 `tr69c`，不再等
TR-069 下发配置。

安装完成后：

```sh
ssh root@192.168.1.1
```

SSH 密码是设备配置里的管理员密码。用 `/data/su --config-pw` 查看。

## uninstall

按同样顺序：先试 8080，再试 LuCI，最后 telnet。

- 8080：直接删 `/data/su`、overlay 里的 `/etc/rc.local` 和
  `/opt/tewakill`。
- LuCI：用 setuid `su` 删除 `/data/su`、`/etc/rc.local` 和
  `/opt/tewakill`。
- telnet：用 setuid `su` 删除同样的文件。

正在运行的 daemon 和 dropbear 留到重启结束，避免释放 netns 触发二次释放。

## 注意

- 端口上限 65535。
- 目标需能连回 `-a` 地址；工具在 root 下会自动加临时 iptables 规则。
- `install.sh` 返回 502 是管理进程重启导致的，文件已写入。
- 同一 build 重复安装会复用 daemon；不同 build 通过 UDS 交接 netns，
  不重新 exploit。旧 daemon 退出前会留下一个 `tkns` holder，保留
  netns/IPC/fake 内存；不要杀它。holder 不能回收内核 slab，彻底清理仍需重启。
