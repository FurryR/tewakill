# SAF 容器持久化：让 su/dropbear 开机自启

静态分析对象（固件 dump）：

```text
extracted/images/rootfs.squashfs   宿主 rootfs（mtd11）
extracted/images/frwk1.squashfs    SAF framework（mtd17，只读）
extracted/images/apps.ubifs        SAF 可写 overlay（mtd10，持久）
mtd_dump/raw/mtd10_apps.bin        UBI 容器（apps 卷）
```

QEMU 里没有 LXC，下面的路径、脚本、内核行为都来自 dump 和源码，未在
容器里动态验证。

## 结论

su/dropbear 不能由宿主 init 直接拉起，因为宿主启动脚本里没有执行用户
目录的入口。可用链路是：

```text
宿主 bcm_boot_launcher
  -> /etc/rc3.d/S59saf        挂载 /opt/upt/apps（ubifs, rw）
  -> /etc/rc3.d/S65smd        smd 启动 SAF LXC 容器
  -> 容器 procd S95done       /etc/rc.local（overlay 可写）
  -> /opt/tewakill/boot.sh    容器内 root
  -> /proc/sys/kernel/modprobe  全局 sysctl 逃逸
  -> 宿主 khelper             初始 mount/PID namespace，宿主 root
  -> overlay/su -c true       启动 rootd + daemon 内置 dropbear :22
```

关键点：

- LuCI 在 SAF 容器里执行，`/proc/1/root` 不是宿主（LXC 新建 PID/mount
  namespace）。
- 容器是**特权容器**：`frwk1/saf/config` 没有 `lxc.id_map`，也没有
  `lxc.cap.drop`；容器 root 就是宿主 uid 0。
- 容器 rootfs 是 overlay：`lower=/opt/upt/framework/saf/rootfs`
  （frwk1 squashfs，只读），`upper=/opt/upt/apps/apps`（ubifs，持久）。
  因此容器内写 `/etc/rc.local`、`/opt/...` 会落到宿主
  `/opt/upt/apps/apps/...`，重启不丢。
- 容器里 `/etc/init.d/done` 的 `boot()` 会执行 `/etc/rc.local`，而
  `etc/rc.d/S95done` 是启用的。这是现成的开机钩子。
- 逃逸不用 `/proc/1/root`，用 `/proc/sys/kernel/modprobe`。4.1 没有
  sysctl 命名空间；`modprobe` 是 0644，`sysctl_perm()` 只按 euid 判断，
  容器 root 可写。写入后在容器里执行一个未知格式文件，`request_module()`
  会让 khelper 在初始命名空间执行 `/var/tmp` 里的脚本，即宿主 root。

## 静态证据

### 1. 宿主启动链

`rootfs/etc/inittab`：

```text
::sysinit:/bin/sh -l -c "bcm_boot_launcher start"
```

`rootfs/etc/rc3.d`：

```text
S25mount-fs     # mount -t jffs2 mtd:data /data
S59saf          # mount_ubi_volume_ng.sh apps apps /opt/upt/apps
S64lxc          # mount -t tmpfs tmpfs /lib/lxc/rootfs
S65smd          # /bin/smd，启动 SAF 容器
```

`rootfs/etc/init.d/mount-fs.sh` 确认 `/data` 是 jffs2，且在容器之前挂载。
宿主没有任何 `/data/...` 的开机执行点。

### 2. SAF 容器配置

`frwk1/saf/config`：

```text
lxc.rootfs = overlayfs:/opt/upt/framework/saf/rootfs:/opt/upt/apps/apps
lxc.network.type = none
lxc.mount.auto = cgroup-full:rw
lxc.mount.entry = /var e8cvar none rw,rbind 0 0
lxc.mount.entry = /tmp e8ctmp none rw,rbind 0 0
lxc.mount.entry = proc proc proc defaults 0 0
lxc.mount.entry = sysfs sys sysfs defaults 0 0
```

没有 `lxc.id_map`、没有 `lxc.cap.drop`、没有 `lxc.namespace.keep`。
`lxc-start` 只支持 `--share-net/ipc/uts`，PID 和 mount namespace 必然是新建的。
所以容器内 `/proc/1` 是容器 init，不是宿主；但 `/e8cvar`、`/e8ctmp`
是宿主 `/var`、`/tmp` 的 rw bind，可用来放宿主可见的 stage2。

### 3. 容器开机钩子

`frwk1/saf/rootfs/etc/init.d/done`：

```sh
boot() {
	...
	[ -f /etc/rc.local ] && {
		sh /etc/rc.local
	}
}
```

`frwk1/saf/rootfs/etc/rc.d/S95done` 启用。`etc/rc.local` 默认只是
`exit 0`，可以被 overlay upper 覆盖。

`apps.ubifs` 解包确认 upper 里已有 `etc/`，但**没有** `etc/rc.local`；
新建即可。upper 里也有 `etc/rc.d/S16cloudclt`，说明 rc.d 可在运行时改。

### 4. 内核行为

`target-config.gz`：

```text
CONFIG_MODULES=y
CONFIG_MODULE_UNLOAD=y
# CONFIG_COREDUMP is not set
CONFIG_UEVENT_HELPER=y
# CONFIG_SECURITY is not set
CONFIG_PID_NS=y
CONFIG_USER_NS=y
```

`4.1.45/fs/proc/proc_sysctl.c`：

```c
static int test_perm(int mode, int op)
{
	if (uid_eq(current_euid(), GLOBAL_ROOT_UID))
		mode >>= 6;
	...
}
```

`modprobe` 表项是 `0644`，所以容器 euid 0 可直接写
`/proc/sys/kernel/modprobe`。

`4.1.45/kernel/kmod.c`：`call_modprobe()` 用 `call_usermodehelper_setup()`，
helper 由 khelper 内核线程执行，继承初始 mount/PID namespace。路径按宿主根
解析，因此 `/var/tmp/.tewakill-stage2` 在宿主 `/var/tmp` 可见即可。

`CONFIG_COREDUMP` 没开，`core_pattern` 不可用。`CONFIG_UEVENT_HELPER` 开着，
`/proc/sys/kernel/hotplug` 也是 0644，可作为第二备选。

## 部署

`persist/` 三个脚本只是构建输入：

```text
install.sh   在容器里以 root 运行，写 overlay + /etc/rc.local
boot.sh      容器开机执行，写 modprobe_path 并触发 stage2
stage2.sh    宿主 khelper 执行，拉起 overlay su（daemon 内置 dropbear）
```

`make` 会把它们和 `exp` 打成 tar.gz 链进 `tewakill`。运行时不需要
`persist/` 目录，也不需要外部 HTTP 服务器：

```sh
make
./tewakill install
```

`install` 做的事情：

1. 用内嵌的 tar.gz 起一次性 HTTP 服务。
2. 通过 LuCI RCE 执行 `rm/mkdir`、`wget+tar`、`install.sh`、`boot.sh`。
3. 立即触发一次宿主侧 `su`；失败则下次开机由容器 `rc.local` 再触发。

安装后：

```text
/opt/tewakill/rc.local      overlay 副本（/etc/rc.local 的源）
/etc/rc.local               容器启动执行
/opt/tewakill/boot.sh       容器侧逃逸
/opt/tewakill/stage2.sh     宿主侧启动器
/opt/tewakill/pw            SSH 密码
/opt/tewakill/su            内嵌的 exp，直接从 ubifs 运行
```

下次重启后，stage2 从 ubifs overlay 运行 su，daemon 启动内置 dropbear，日志在
`/tmp/tewakill.log`。`/data` 只读 `Tr69DownWanInfo`，不写任何东西。SSH 仍是：

```sh
ssh root@192.168.1.1
```

## 顺带关遥测

遥测逻辑已经移到 `exp` daemon 自己（`exp/exp.c`）。exploit 成功、daemon
启动后做三件事：

1. 一次性把 overlay 里的遥测地址改成环回：
   - `etc/config/cloudclient`：`abi0` 的 `address`/`port`
   - `etc/config/opmaintain`：MQTT `brokeraddr`/`brokerport`、DMP `dmpaddr`
   - `opt/apps/xrobotv3/data/xrobot.xml`：`ACS Host`/`SecondaryHost`
2. fork 一个 watchdog，每 30 秒扫描 `/proc` 杀进程（防 appmgr 拉起）：
   `cloudclient`、`opmaintainv3`、`xrobotv3`、`u01v3`、`b01odmv3`、
   `inter_conndv3`、`diagterm`、`ommonitord`、`ontLoader`、`loader.sh`、
   `vpnclient`。
3. watchdog 同时处理 `tr69c` 的条件。

`stage2.sh` 只负责启动 `su`/dropbear，不再带遥测 watchdog。

`tr69c` 不立刻杀。静态分析里它自己写这些标记：

```text
/var/RegDowning     正在做 LOID/配置注册
/var/RegDowned      注册/SetParameterValues 已处理完
/data/Tr69DownWanInfo   ACS 下发过 WAN 配置（持久）
```

所以逻辑是：

```text
/tmp/.tewakill-tr069-done 存在    -> 直接杀 tr69c
/data/Tr69DownWanInfo 存在        -> 直接杀 tr69c
/var/RegDowned 出现               -> 写 /tmp/.tewakill-tr069-done，再杀
都没有                            -> tr69c 继续跑，等它完成开通
```

`/var` 是 tmpfs，重启后 `RegDowned` 会消失；标记也放在 tmpfs，避免写
2 MB 的 jffs2。恢复出厂/换省后直接重启即可重新等 tr69c。

```sh
rm -f /tmp/.tewakill-tr069-done
```

如果 ACS 永远不下发，`tr69c` 会一直留着。确认不需要再开通后可以手动踹：

```sh
touch /tmp/.tewakill-tr069-done
```

`omcid`（OMCI/OLT 管理）默认**不杀**，避免把 PON 管理面一起打断；要一起干就把
`telemetry_pass()` 的名单里加上 `omcid`。`smd`/`ecms`/`uhttpd` 也保留，否则本地 Web、
telnet、FTP 入口会受影响。

## 为什么 su 只能在宿主跑

`su`（`exp`）自己做 `unshare(CLONE_NEWUSER/NEWNET)`，并且靠持有子
netns 来维持悬空的 `route4_filter`。如果它已经在 SAF 容器的 mount/PID
namespace 里，`/proc/1/ns/net` 是容器 init，不是宿主；daemon 的 netns
生命周期也不对。所以：

- `boot.sh` 只做容器内的清理和 modprobe 触发，**不直接 exec su**。
- `stage2.sh` 由 `modprobe_path` 的 khelper 拉起，处于初始 mount/PID/user
  namespace，才允许执行 overlay 里的 `su -c true`（其 daemon 启动 dropbear）。
- `stage2.sh` 开头检查 `/proc/1/root/etc/rc3.d/S25mount-fs`；不是宿主就
  直接退出，避免在容器里误跑。
- `install.sh` 只写 overlay 和 `/etc/rc.local`，不启动 su。
- `tewakill install` 安装完会调用一次 `boot.sh`；真正执行 su 的仍然是
  host-side `stage2.sh`。

## 验证

内核侧已在同源 4.1.45 QEMU（`vmlinux-r1`，4Kc）实测：

1. 进程 `unshare(CLONE_NEWNS|NEWPID|NEWIPC|NEWUTS)`，在新 mount namespace 里
   把 tmpfs 挂到 `/var/tmp`，放一个写 `/var/tmp/NS` 的 `probe.sh`。
2. 宿主 `/var/tmp` 放一个写 `/var/tmp/HOST` 的 `probe.sh`。
3. namespace 内写 `/proc/sys/kernel/modprobe=/var/tmp/probe.sh`，执行未知格式
   文件触发 `request_module`。

结果：

```text
/var/tmp/HOST 存在    # 宿主 probe 被执行
/var/tmp/NS 不存在    # namespace 里的 probe 没执行
```

说明 helper 由 khelper 在初始 mount namespace 执行，不是继承调用者。
`boot.sh` 现在还会等宿主 stage2 写回 `/e8cvar/tmp/.tewakill-stage2.ok`，
拿不到标记就认为逃逸失败，不会当成功。

## setuid / euid0

`install.sh` 把 `su` 写成 `4755`，放在 ubifs overlay
`/opt/tewakill/su`。`/opt/upt/apps` 没有 `nosuid`，所以 telnetuser 可以
直接执行它以 root 身份运行命令，不需要管理密码。

`exp` daemon 启动时检查 `geteuid()`：为 0 就跳过 CVE，直接起
telemetry/dropbear/rootd，日志打印 `[euid 0, skip exploit]`。

`/tmp` 指向 `/var/tmp`，属于 tmpfs 且带 `nosuid`，放在那里的 su 仍会
走 CVE。第一次从 telnet 引导时如果还没有 setuid 副本，`tewakill` 用
`busybox nc` 把 bundle 拉到 `/var/tmp/tk`（该目录不可写时退回
`/var/tk`）。这两个位置在 tmpfs 上、带 `nosuid`，但没关系：副本只用于
第一次 CVE 引导，真正长期使用的是 overlay 里的 4755 副本。出厂固件的
`/var/tmp` 是 `0755`，`telnetuser` 不能写，所以实际会退回 `/var/tk`。

`persist/install-host.sh` 可以在宿主 root shell 里执行，把
`boot.sh`/`stage2.sh`/setuid `su` 写进 overlay、安装 `/etc/rc.local`、
创建 `/data/su`，然后启动 daemon。

## 密码来源

宿主 daemon 启动 dropbear 前读 `/data/psi`（失败再读 `/data/psibackup`）：

1. 解 `<compressed ... len=N>` LZW，得到 PSI XML
2. 取 `<UserPassword>`，base64 解码
3. 失败则取明文 `<FtpPassword>`
4. 再失败用 `EXP_ROOT_PW`
5. 最后回退 `useradmin`

`su --config-pw` 可以直接打印解出来的密码。真机验证为 `jsqer`。

初始 LuCI 登录仍然需要 `-P`：读 `/data` 需要先有宿主 root，而 LuCI 登录
是拿到 root 之前的认证入口。dropbear 的 root 密码则由配置决定。

## buildhash 与 UDS 交接

`exp` 启动时对 `/proc/self/exe` 做 FNV-1a，写入 `/var/tmp/rootd.build`。

- 新 `su` 算出同一个 hash：直接复用已有 daemon，不再跑 exploit，避免重复开
  netns。
- hash 不同且当前是 root：连旧 daemon 的 rootd UDS，发 `NETFD\n`，旧 daemon
  通过 `SCM_RIGHTS` 把持有的 netns fd 直接传回。新 daemon 拿着这个 fd 启动，
  不重新 exploit；旧 daemon 原样留着。
- 没有旧 daemon / 交接失败 / 非 root：正常跑 exploit。旧 netns fd 仍在旧
  daemon 手里，不关闭、不 kill，等重启回收，避免 route4 悬空对象被释放触发
  panic。

不额外 fork netd 进程；交接只走 rootd UDS。

## 卸载

在容器里：

```sh
rm -f /etc/rc.local /opt/tewakill/rc.local
rm -rf /opt/tewakill
```

`/etc/rc.local` 删除 upper 副本后，lower 的原文件重新可见。宿主侧如已写入
`modprobe_path`，恢复：

```sh
echo /sbin/modprobe > /proc/sys/kernel/modprobe
```

## 风险

- `modprobe_path` 是全局设置。脚本跑完立即恢复，但失败时要手动恢复。
- 目标 `PANIC_ON_OOPS=1`；`su` 的 reclaim 失败可能 5 秒后重启。QEMU 4Kc
  上以 uid 100 和 uid 0 都验证过能成功启动 dropbear，但真机仍按不可靠处理。
- 容器 rc.local 依赖 `apps.ubifs` 持久化。整机升级或擦除 mtd10 会丢失。
- 宿主 `/var`、`/tmp` 是 tmpfs，stage2 每次开机由 `boot.sh` 重新放置。
- 如果后续固件把容器改成非特权（加 `lxc.id_map`/`cap.drop`），
  `modprobe_path` 写入会被拒绝；那时需要换 `open_by_handle_at` 或容器 CVE。
