# tewakill

TEWA-708G 光猫的 homebrew 工具包。一个二进制完成 root、SSH 和开机自启，
exploit 与持久化脚本都内嵌在里面，运行时不依赖外部文件。

支持：TEWA-708G（BCM96848X，MIPS32 大端，Linux 4.1.45）。
主机端提供 x86-64、arm64、armv7 三个版本。

## 功能

- 一条命令安装 root、SSH 和开机自启
- 重启后自动恢复 SSH
- 关闭厂商遥测和远程维护进程
- daemon 检测到 setuid/root 时跳过 CVE
- SSH 密码直接读设备配置，不保存、不硬编码
- 程序放在可写 overlay；`/data` 只放 `su` symlink 和 SSH host key

## 快速开始

安装持久化（必装）：

```sh
./tewakill install
```

默认目标 `192.168.1.1`。启动先要管理密码，利用顺序：

```text
password -> 8080 login/RCE -> LuCI -> telnet
```

8080 先登录 `useradmin` 会话，再走 `/createNewFolder.json` 的
`directoryname` 命令注入，以宿主 root 执行。8080 不可用再用同一个密码走
LuCI；LuCI 也失败才回退 telnet（默认 `telnetuser/telnetuser`）。卸载：

```sh
./tewakill uninstall
```

`-P` 用于 8080 登录和 LuCI。拿到 root 后，daemon 从设备配置里读
管理员密码，SSH 用这个密码登录：

```sh
ssh root@192.168.1.1
```

查看 daemon 解出来的密码：

```sh
/data/su --config-pw
```

安装会同时清理遥测进程，包括 TR-069（`tr69c`）；不再等待配置下发。

## 下载

仓库不放二进制。GitHub Actions 在 tag 上构建并发布：

```text
exp                     MIPS32 大端 exploit
dropbear-mips.upx       内嵌 dropbear
tewakill-linux-amd64    x86-64 上传器
tewakill-linux-arm64    arm64 上传器
tewakill-linux-armv7    armv7l 上传器
SHA256SUMS              发布文件哈希
```

从 Releases 页面下载，或本地用下面的命令构建。

## 构建

需要 MIPS32 大端 musl 工具链和 UPX 5.x。arm 版本另需对应交叉工具链。

工具链放 `toolchain/`，或设置 `TC_ROOT`：

```sh
toolchain/
  mips-linux-musl-cross/
  aarch64-linux-musl-cross/
  arm-linux-musleabihf-cross/
  upx
```

```sh
make                  # 构建 exp，再链进 tewakill
make tewakill-arm64
make tewakill-armv7
```

详细步骤见 [docs/BUILD.md](docs/BUILD.md)。

## 目录

```text
tewakill.c        主机端上传器，内嵌 exp 和持久化 bundle
exp/              MIPS exploit、dropbear 加载器
persist/          开机自启和宿主侧启动脚本
tools/            辅助脚本
docs/             构建、使用和实现细节
```

使用说明见 [docs/TEWAKILL.md](docs/TEWAKILL.md)。
持久化说明见 [docs/PERSIST.md](docs/PERSIST.md)。

## 注意

- 第一次运行会执行 exploit。目标可能重启或 panic，先在能恢复的设备上测试。
- 杀掉 daemon 可能释放 netns 并触发二次释放，重启前不要动它。
- 只在你拥有或明确获授权的设备上使用。
- 完整条款见 [DISCLAIMER.md](DISCLAIMER.md)。

## 鸣谢

- CVE-2022-2588 由 **Zhenpeng Lin** 发现，感谢他和 Trend Micro 的
  Zero Day Initiative。修复提交见
  [docs/CVE-2022-2588.md](docs/CVE-2022-2588.md)。
- 公开利用思路参考 Markakd 的
  [CVE-2022-2588](https://github.com/Markakd/CVE-2022-2588)。
- SSH 使用 **Dropbear**，感谢 Matt Johnston 和 Dropbear 项目：
  <https://matt.ucc.asn.au/dropbear/dropbear.html>。
- 感谢 libtomcrypt/libtommath、musl 和 UPX。

## 许可证

原创代码版权 (C) 2026 furryr，使用 **AGPL-3.0-or-later**，见
[LICENSE](LICENSE)。分发修改版或作为网络服务提供时，必须按 AGPL 提供
完整对应源码；不允许闭源再分发。

Dropbear 是 GPLv2-or-later，保持其上游许可证；UPX 只作为构建工具。
