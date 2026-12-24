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

## 1.1 栈窗几何（静态逐帧，G3 窗口）

> 运行时手段在本机不可用：`perf_event_open` 返回 `EACCES`（`perf_event_paranoid=3`），设备没有
> pstore（`/sys/fs/pstore`、`/proc/pstore` 均不存在），因此窗口落点只能由 `vmlinux.elf` 逐帧推导。
> 记号：`S_top` = EL0 进入时的内核栈顶（16 KiB 线程栈的 `stack_base + 0x4000`）；
> `E = S_top - 0x140`（`vectors+0x408: sub sp,sp,#0x140`）。下文偏移以 `E` 或 `W` 为基准。

### 载体 A：IPv4 `MCAST_JOIN_SOURCE_GROUP(46)`，`optlen = 0x108`

| # | 帧 | 地址 | sub sp | 证据（`vmlinux.elf` 反汇编） |
|---|---|---|---|---|
| 0 | `vectors+0x408`（EL0 sync） | `0xffffff8008083408` | `0x140` | `sub sp, sp, #0x140` |
| 1 | `SyS_setsockopt` | `0xffffff8009068a10` | `0x50` | `str x25, [sp, #-0x50]!` |
| 2 | `sock_common_setsockopt` | `0xffffff8009071c48` | `0x10` | `stp x29, x30, [sp, #-0x10]!` |
| 3 | `udp_setsockopt` | `0xffffff8009148108` | `0x10` | `stp x29, x30, [sp, #-0x10]!`；`level != 0x11/0x88` → `bl ip_setsockopt` |
| 4 | `ip_setsockopt` | `0xffffff8009119dc0` | `0x30` | `stp x22, x21, [sp, #-0x30]!`；`cbz w1`（`level=IPPROTO_IP=0`）→ `bl do_ip_setsockopt` |
| 5 | `do_ip_setsockopt` | `0xffffff8009119e50` | `0x190` | `sub sp, sp, #0x190` |

- 拷贝：`0xffffff800911a0c4 mov w2, #0x108` / `0xffffff800911a0c8 add x0, sp, #0x20` /
  `bl __arch_copy_from_user`。目标 `do_ip_setsockopt sp+0x20`，所以
  **`W = S_top - (0x140+0x50+0x10+0x10+0x30+0x190) + 0x20 = E - 0x210`**；
  线程栈 0x4000 → `W` 页内偏移 **`0x3CB0`**；窗口 `[W, W+0x108)`。
- 拒绝路径（reject by construction）：拷贝后
  `0xffffff800911a0e0 ldrh w8, [sp, #0x28]` → `buf+0x08` 须 `== 2`（AF_INET）；
  `0xffffff800911a0ec ldrh w8, [sp, #0xa8]` → `buf+0x88` 须 `== 2`；
  任一不等 → `0xffffff800911a9f0 mov w20, #-0x63`（`-EADDRNOTAVAIL = -99`）→ `release_sock` 返回。
  这两个偏移就是 G3 槽位表里 `W+0x08` / `W+0x88` 的 family 槽。

### 执行线程的 futex 残留：`FUTEX_WAIT_REQUEUE_PI`

| # | 帧 | 地址 | sub sp | 证据 |
|---|---|---|---|---|
| 0 | `vectors+0x408`（EL0 sync） | `0xffffff8008083408` | `0x140` | 同上 |
| 1 | `SyS_futex` | `0xffffff80081d2ae8` | `0x70` | `sub sp, sp, #0x70` |
| 2 | `do_futex` | `0xffffff80081cf548` | `0x1F0` | `sub sp, sp, #0x1f0`；`str xzr,[sp,#0x58]`（`futex_q`）、`str xzr,[sp,#0xd0]`（`rt_mutex_waiter`） |

- `rt_mutex_waiter` 在 `do_futex sp+0xD0` → 距栈顶 `0x140+0x70+0x1F0-0xD0 = 0x2D0` →
  **`waiter = E - 0x190 = W + 0x80`**，域 `[W+0x80, W+0xD0)`。
- 对照：Y7s `W = E - 0x270, waiter = W + 0x90`；X70 `W = E - 0x2A0, waiter = W + 0x90`。
- X27 的 `waiter` 比 Y7s 提前 0x10：若沿用 Y7s 的 `T = W+0x40`，伪 fops 表的
  `poll(0x80)` / `unlocked_ioctl(0x88)` 等会落进 waiter 域。X27 改用 **layout A：`T = W+0x08`**
  （槽位表见 `src/g3_layout_x27.h`）。

## 2. 未完成项 / 下一步

1. ~~运行时项 #11、#12~~ 已补测（见上表第 11、12 行）：shell 下 kallsyms/kptr/dmesg 全不可读，perf 被拒。
2. ~~栈窗几何~~ 已由静态逐帧推导给出（§1.1）；**运行时未验证**——perf 与 pstore 都不可用，
   S2「stamp 定位读回」目前没有现成手段，只能靠 `src/x27_canary.c`（S1）先验证编排与拒绝路径。
3. ~~`prepare_kernel_cred` 地址~~ 已定位（见上表 6c/6d/6e）。
4. 待上机：S1 canary（`src/x27_canary.c`）——EDEADLK ≤32 次 + IPv4 载体 `-1/EADDRNOTAVAIL`，
   不写 cred、不挂桥、不造内核指针；需单独确认后再上机（可能触发崩溃/重启）。
5. 后续 LKM 阶段需要与 `4.14.117-perf+` 匹配的内核源码树 + X27 完整 kernel config
   （`MODVERSIONS=y`、`MODULE_SIG_FORCE=y`、`MODULE_SIG_SHA512=y` 需处理）。
