# 21dirtywrap — CVE-2026-145930 Dirty Wrap（kTLS page-cache 写入）

> Linux 内核 kTLS 子系统的 `sk_msg_clone()` 游标处理缺陷。攻击者在内核 kTLS 发送路径上组合 `splice()` 与 `send()`，利用 `sk_msg` 环形缓冲区槽位合并后游标落在空槽的问题，使复制循环回绕并写入只读文件的 page cache。上游 PoC 默认将 `/bin/su` 入口代码改写为 `setuid(0)` + `execve("/bin/sh")` 的 x86-64 shellcode，随后执行 `su` 即可获得 root shell。只影响内存中的页缓存，不改写磁盘文件；重启或丢弃页缓存后恢复。

| 项 | 值 |
|---|---|
| CVE | CVE-2026-145930 |
| 漏洞类型 | 内核 page-cache 写入（kTLS） |
| 影响内核 | Linux 4.20 ~ 7.4-rc6；修复于 7.4-rc6 及 6.1.195 / 6.6.165 / 6.12.122 / 6.18.68 / 7.3.9；RHEL 8.10（4.18 回移植）等发行版内核也可能受影响 |
| 披露时间 | 2026-12-16 |
| 官方来源 | [AgusNicco/DirtyWrap](https://github.com/AgusNicco/DirtyWrap) |
| 源码语言 | Python（x86-64 目标） |

## 漏洞概述

- 引入于 v4.20 的 kTLS `sk_msg` 改造（`d829e9c4112b`）；2023 年的 CVE-2024-0646 修复不完整，只堵住了直接写入，留下了游标回绕路径。
- `sk_msg_clone()` 在环形缓冲区末尾条目与新数据地址连续时会合并条目；配合两次 `splice()` 可让游标停在空槽，后续 `send()` 从空槽开始复制并回绕到记录首槽，写入由 `splice()` 引入的只读文件 page cache。
- 新内核（含 `splice_to_socket()`，约 6.5+）走确定性路径；旧内核自动回退到多线程竞态路径，失败的竞态不会破坏目标文件。
- 最终修复为 `80a141905909`（v7.4-rc6）：`send()` 复制前自行设置游标，不再信任先前留下的游标状态。

## 前置条件

- 非特权本地用户，Python 3 与 `ctypes`。
- 可用的 loopback TCP、pipe 与 `splice()`；目标默认是 x86-64 的 `/bin/su`。
- `tls` 内核模块可用。脚本会尝试通过 `aa-exec -p rpm` 或 `unshare -Urn ip l a x type bond` 自动加载 `tls`；若系统禁止非特权 user namespace 且尚未加载 `tls`，自动加载可能失败。
- SELinux enforcing 不阻止该利用；默认 Docker 容器在宿主机已加载 `tls` 时也可能受影响。

## 目录结构

| 文件 | 说明 |
|---|---|
| `DirtyWrap.py` | 上游 PoC，纯 Python；文件头保留 SPDX MIT 与原作者版权声明 |
| `build.sh` | 无编译步骤，仅将脚本复制到输出目录 |
| `README.md` | 本条目录说明 |

上游仓库未附独立 `LICENSE` 文件，`DirtyWrap.py` 文件头声明 `SPDX-License-Identifier: MIT`，版权归 Juan Agustin Niccolini 所有。

## 构建

```bash
./build.sh <outdir> [gnu|musl]    # 复制脚本，无需编译
```

也可以直接在条目目录中运行，不依赖 `bin/`。

## 用法

```bash
python3 DirtyWrap.py
```

成功后脚本会 `exec /bin/su`，由于 `/bin/su` 的页缓存已被改写，将直接获得 root shell。修复后的内核上脚本会持续重试且无效果，按 `Ctrl-C` 中断。

> 仅用于明确授权的安全测试、研究或 CTF。该脚本会改写当前系统的 `/bin/su` 页缓存，请只在一次性虚拟机或隔离靶机中运行，不要在宿主机直接执行。

## 恢复与缓解

- 恢复：以 root 执行 `echo 3 > /proc/sys/vm/drop_caches` 丢弃被修改的页缓存，或直接重启；磁盘上的 `/bin/su` 未被修改。
- 临时缓解：禁止加载 `tls` 模块并卸载相关模块：

  ```bash
  echo "install tls /bin/false" | sudo tee /etc/modprobe.d/dirtywrap.conf
  sudo modprobe -r bonding tls
  lsmod | grep -w tls    # 应无输出
  ```

  `blacklist tls` 不足以缓解，因为 `bonding` 会作为依赖加载 `tls`。该配置同时会禁用依赖 kTLS 或 `bonding` 的服务，长期方案是升级到已修复内核。
- 限制非特权 user namespace 只能阻断脚本的自动加载路径，不能防护已自行加载 `tls` 的系统。

## 与 Copy Fail / Dirty Frag 的关系

同属通过 `splice()` 触发的 page-cache 写入家族，但 Dirty Wrap 位于内核 TLS 代码路径，与 AF_ALG / xfrm-ESP / RxRPC 不同；它们各自的缓解措施不能互相替代。

## 参考

- [上游仓库 AgusNicco/DirtyWrap](https://github.com/AgusNicco/DirtyWrap)
- [作者技术分析](https://agus.red/DirtyWrap)
- [CVE-2026-145930](https://www.cve.org/CVERecord?id=CVE-2026-145930)
- [修复提交 80a141905909](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/commit/?id=80a141905909ae1f46938180e7fb8c7291363c9a)
- [引入提交 d829e9c4112b](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/commit/?id=d829e9c4112b)
- [CVE 公告](https://lore.kernel.org/linux-cve-announce/2026121619-CVE-2026-145930-41d3@gregkh/)
