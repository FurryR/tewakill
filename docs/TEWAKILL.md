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

默认目标 `192.168.1.1`。省略 `-P` 时先试 telnet 23（默认
`telnetuser/telnetuser`，可用 `ONT_USER`/`ONT_PASS` 覆盖）；失败才提示
输入管理密码。密码只用于登录设备管理页面，不保存。安装后 dropbear 的
密码由设备 `/data/psi` 里的 `<UserPassword>` 决定。

常用选项：

```text
-P, --password PASS    device admin password
-p, --port PORT        local serve port (default random)
    --http-port PORT   target admin port (default 80)
-l, --listen IP        local bind IP
-a, --advertise IP     IP the target connects to
-t, --timeout SEC      server timeout (default 120)
-T, --token TOKEN      skip token scraping
-C, --cookie VALUE     sysauth cookie (with -T)
    --no-probe         skip injection probe
-n, --dry-run          print commands only
-v, --verbose
```

## install

两条路径：

1. **telnet**：起一次性 TCP 服务，让目标用 `busybox nc` 把 bundle 拉到
   `/var/tmp/tk`（不可写时退回 `/var/tk`），再用已经存在的 setuid
   `su` 安装。没有 setuid `su` 时，临时副本走一次 CVE 起 daemon。
2. **管理页面 RCE**：登录取 token，探测注入字段，把内嵌 bundle 拉到
   `/tmp/t`，写入 overlay，安装 `/etc/rc.local`，再经 `boot.sh` 逃逸到
   宿主启动 daemon。

bundle 内嵌，不依赖外部文件。`/data` 只放一个 `/data/su` symlink，
不放二进制和日志。安装同时清理厂商遥测进程；TR-069 等设备下发配置后
再关闭。

安装完成后：

```sh
ssh root@192.168.1.1
```

SSH 密码是设备配置里的管理员密码。用 `/data/su --config-pw` 查看。

## uninstall

优先走 telnet：用 setuid `su` 删除 `/data/su`、`/etc/rc.local` 和
`/opt/tewakill`。没有 telnet 时走管理页面 RCE。正在运行的 daemon 和
dropbear 留到重启结束，避免释放 netns 触发二次释放。

## 注意

- 端口上限 65535。
- 目标需能连回 `-a` 地址；工具在 root 下会自动加临时 iptables 规则。
- `install.sh` 返回 502 是管理进程重启导致的，文件已写入。
- 同一 build 重复安装会复用 daemon；不同 build 通过 UDS 交接 netns，
  不重新 exploit。
