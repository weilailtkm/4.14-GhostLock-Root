# 参考机型：vivo X27（PD1838）

> 本页是 X27 移植的静态侦察记录（阶段 02）。**未在设备上跑过任何内核原语。**
> 证据分两类：`static` = 反汇编 `vmlinux.elf`（由本机 boot.img 的 4.14.117 Image + kallsyms 重建）；
> `runtime` = 设备读回（待补，见文末）。

## 0. 设备与内核指纹

| 项 | 值 | 来源 |
|---|---|---|
| 型号 | vivo X27 / V1838A / PD1838（SM6150） | `getprop` |
| 系统 | Android 10（`QP1A.190711.020`，`user/release-keys`） | `getprop` |
| 内核 | `Linux version 4.14.117-perf+ (compiler@compiler0175) (clang 8.0.12) #1 SMP PREEMPT Fri Jan 9 19:20:49 CST 2026` | 设备 `uname` 与 boot.img 解压串逐字符一致 |
| 固件 | 全量包 `boot.img`（ANDROID! v1，page 4096）→ gzip → arm64 `Image`（35,723,280 B） | 固件全量包 |
| Image 头 | `text_offset=0x80000`，`image_size=0x02738000`，magic `ARMd` | 解压镜像 |
| kallsyms | 97,717 项，可完整解出 | 重建 `vmlinux.elf` |

相关 config（从 Image 内嵌 IKCONFIG 解出）：`KALLSYMS_ALL=y`、`KALLSYMS_BASE_RELATIVE=y`、
`RANDOMIZE_BASE=y`、`RELOCATABLE=y`、`MODVERSIONS=y`、`MODULE_SIG=y`、`MODULE_SIG_FORCE=y`、
`MODULE_SIG_SHA512=y`、`KPROBES` 未开、`LTO` 未开、`IKCONFIG_PROC=y`。

> 注意：kallsyms 里**缺** `commit_creds`、`prepare_kernel_cred` 等少数符号（kallsyms/ELF 符号表均无），
> 需要靠反汇编定位，不能依赖符号名。

## 1. 结构偏移（12 项侦察）

| # | 项 | 取值 | 验证路径（static） |
|---|---|---|---|
| 1 | 内核基址（slide=0） | `0xffffff8008080000` | Image `text_offset=0x80000`；vmlinux `_text` 符号 |
| 2 | `rq->curr` | `+0x8f8`（rq 内） | `__schedule`：`ldr x21,[x19,#0x8f8]`（prev），`str x24,[x19,#0x8f8]`（next） |
| 3 | `task->files` | `+0x860` | `exit_files`：`ldr x19,[x0,#0x860]` |
| 3b | `task->files` 锁 | `+0x8f0` | `exit_files`：`add x21,x0,#0x8f0` |
| 4 | `files->fdt` | `+0x20` | `__alloc_fd`：`ldr x26,[x22,#0x20]`；`do_dup2` 同 |
| 4b | `fdt->fd` | `+0x08` | `do_dup2`：`ldr x9,[x8,#8]` |
| 4c | `fdt->open_fds` / `close_on_exec` / `max_fds` | `+0x18` / `+0x10` / `+0x00` | `do_dup2`、`__alloc_fd` |
| 5 | `struct file`: `f_path.dentry` / `f_inode` / `f_op` / `f_count` | `+0x18` / `+0x20` / `+0x28` / `+0x38` | `do_dentry_open`（`str x21,[x19,#0x20]`、`str x8,[x25,#0x28]!`）、`__fput`、`do_dup2`（`add x9,x1,#0x38`） |
| 6 | `task->cred` / `task->real_cred` | `+0x6a0` / `+0x850` | `copy_creds`：`ldr x8,[x19,#0x6a0]`、`str x8,[x19,#0x850]`；`commit_creds`：`add x8,x19,#0x850` / `add x9,x19,#0x6a0` + `stlr` |
| 6b | `commit_creds` | `0xffffff8008126248` | kallsyms 缺名；按 `sp_el0` 读 current、写 `+0x850/+0x6a0` 识别 |
| 6c | `prepare_kernel_cred` | `0xffffff8008126580` | kallsyms 缺名；`ldr x0,[cred_jar]; kmem_cache_alloc`，`daemon==0` 分支取 `init_cred` |
| 6d | `override_creds` / `revert_creds` | `0xffffff80081264D0` / `0xffffff8008126500` | 紧随 commit_creds 之后 |
| 6e | `init_cred` | `0xffffff800a038520` | `prepare_kernel_cred` 的 `adrp 0xa038000 + 0x520` |
| 7 | pidhash 常数 | `0x61c8864680b583eb` | `find_task_by_pid_ns`：`mov 0x83eb/0x80b5/0x8646/0x61c8` 拼 64 位乘数 |
| 7b | `pid_hash`（指针全局） | `0xffffff800a2a21c8` | `find_task_by_pid_ns`：`adrp 0xa2a2000 + ldr [x9,#0x1c8]`；符号表同名 `pid_hash` 一致 |
| 7c | `pidhash_shift` | `0xffffff800a038314` | `find_task_by_pid_ns`：`adrp 0xa038000; ldr w8,[x8,#0x314]; neg w8` |
| 8 | `selinux_enabled` | `0xffffff8009a50eb8` | `selinux_is_enabled`：`ldr w8,[0x9a50000+0xeb8]` |
| 8b | `selinux_enforcing` | `0xffffff8009a50ebc` | `enforcing_setup`：`str w8,[0x9a50000+0xebc]` |
| 9 | RW 别名通道 | **待查** | 需静态搜 OEM 私有映射或找通用替代；`/dev/mem` 等入口未测 |
| 10 | futex / 栈窗几何 | 见 §1.1：IPv4 MCAST 窗口 `W=E-0x210`，`rt_mutex_waiter = E-0x190 = W+0x80` | 逐帧反汇编（perf 被 `perf_event_paranoid=3` 拒绝，运行时未测）；`futex_wait` 帧 `0x130`，`futex_lock_pi` 帧 `0x180` |
| 10b | futex 杂项 | `futex_hashsize` 全局：`0xffffff800a00e180`（`futex_init` 写 `[0xa00e000+0x180]`） | `futex_init` |
| 11 | kptr / kallsyms 可读性 | **shell 全部不可读**：`/proc/kallsyms` Permission denied、`/proc/sys/kernel/kptr_restrict` Permission denied、`dmesg_restrict` Permission denied；`perf_event_paranoid=3`；`ro.build.type=user`、`ro.debuggable=0` | runtime（adb shell uid 2000） |
| 12 | OEM 守护画像 | shell caps=0（`CapBnd=0xc0`、Seccomp=0、`u:r:shell:s0`）；root 常驻：`vivo_defend`(593)、`vivo_daemon`(965)、`vendor.vivo.hardware.vperf@1.0-service`(784)、`vendor.vivo.hardware.atcmd@1.0-service`(766)、`vivoatcmd`(732)、`vivoem`(752)；`/proc/modules` 可读但地址全零 | runtime（adb shell） |

参考值对比（Y7s / X70 见 `docs/reference/offsets.md`）：X27 的 `task->cred +0x6a0`、
`real_cred +0x850`、`files +0x860`、`rq->curr +0x8f8` 与两台参考机都不同——OEM 重排成立，
X27 必须用本表，不能套 Y7s/X70 的常数。

## 2. 未完成项 / 下一步

1. 运行时项 #11、#12：需要 adb。当前主机 5037 端口被 Chimera.exe 占用（`Get-NetTCPConnection`
   确认 PID 对应 `C:/Program Files (x86)\Chimera\Chimera.exe`），另起 5038 端口看不到设备；
   关闭 Chimera 后即可补测。
2. 栈窗几何（阶段 03 前置）：X27 的 `sys_adjtimex` / `do_ip_setsockopt` / `do_ipv6_setsockopt`
   候选载体落点，需运行时 perf 采样或 pstore 定位，尚未测。
3. `prepare_kernel_cred` 地址：kallsyms 缺名，需从反汇编定位。
4. 后续 LKM 阶段需要与 `4.14.117-perf+` 匹配的内核源码树 + X27 完整 kernel config。
