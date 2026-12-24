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
- X27 的 `waiter` 比 Y7s 提前 0x10，`F`（miscdevice）占 `W+0x20..W+0x40`。
  **`T = W+0x40`（layout B）**，槽位表见 `src/g3_layout_x27.h`，理由见 §1.3。

### 布局 B（`T = W+0x40`）：为什么不是 `T = W+0x08`

`sched_setattr(tid, SCHED_NORMAL)` 触发的 `rt_mutex_adjust_prio_chain` 会把 waiter
从 fake_lock 的等待树上擦掉再重插，**触发后**窗口内出现以下写入（§1.3 有指令证据）：

| 窗口地址 | 触发后值 | 说明 |
|---|---|---|
| `W+0x08` | `waiter` | `fake_lock.waiters.rb_root.rb_node`（重插：`str x25,[x12]`，x12=lock+8） |
| `W+0x10` | `waiter` | `rb_leftmost`（`rb_insert_color_cached`: `str x0,[x1,#8]`） |
| `W+0x30` 外 | — | `*(misc_list) = W+0x38`、`*(W+0x38) = misc_list-8`（rb_erase 写父节点/子节点） |
| `W+0x80` | `1` | `waiter.tree.parent_color`（RB_BLACK 根） |
| `W+0x88` | `0` | `waiter.tree.rb_right`（`stp x8,xzr,[x25]`，x8=0） |
| `W+0x90` | `0` | `waiter.tree.rb_left`（`str xzr,[x25,#0x10]`） |
| `W+0xC0` | `120` | `waiter.prio := task->prio`（`ldr w10,[x19,#0xa0]`） |
| `W+0xC8` | `0` | `waiter.deadline := task->dl.deadline`（`ldr x11,[x19,#0x450]`） |

- 旧的 **layout A（`T=W+0x08`）被否决**：`W+0x08` 触发后变成 `waiter` 指针，而 layout A
  的 `fops.owner` 正落在 `W+0x08`；`misc_open` 对 `fops->owner` 调 `try_module_get`
  （`ldr x0,[x8]; cbz x0`…`ldr [x0,#0x318]` 原子加减），会读写 `waiter+0x318 = W+0x398`，
  越出 16 KiB 线程栈顶，直接崩。
- layout B 把 `owner` 放在 `W+0x40`（触发后恒 0），`try_module_get(NULL)` 不走引用计数；
  `unlocked_ioctl` 落在 `W+0x88`（= `waiter.tree.rb_right`，触发后 0）→ `ioctl()` 返回
  `-ENOTTY`（HIT 判据，`vfs_ioctl` `ldr x8,[x8,#0x48]; cbz -> mov x19,#-0x19`）。
- **毒槽（触发后非零，绝不能调用）**：`poll`（`W+0x80`=1，**禁止 poll/select/epoll**）、
  `fsync`（`W+0xB8`=fake_lock）、`fasync`（`W+0xC0`=120，仅 `O_ASYNC` 才会碰）。
- **`mmap` 也绝不能在伪 fd 上调**：X27 的 `mmap_region` 对 `f_op->mmap` **不判空**
  （`ldr x8,[x25,#0x28]; ldr x8,[x8,#0x58]; blr x8`），NULL 会 BLR 到 0；F在 layout B 下也
  确实是 NULL。所以 HIT 只能靠 `ioctl -> -ENOTTY`；`read`（`-EINVAL`）可作辅助。

## 1.2 misc 链（G3 写入桥，静态证据）

| 项 | 值 | 证据（`vmlinux.elf`） |
|---|---|---|
| `misc_mtx` | `0xffffff800a10dad0` | `misc_open`: `adrp 0xa10d000; add x0,#0xad0; bl mutex_lock` |
| `misc_list` | `0xffffff800a10daf8` | `misc_open`: `add x23,#0xaf8`；`ldr x22,[x23]`；`cmp x22,x23` 空判 |
| `miscdevice.list` | `+0x18` | `misc_open`: `mov x24,x22; ldr w8,[x24,#-0x18]!` → `minor` 在 `node-0x18` |
| `miscdevice.fops` | `+0x10` | `ldr x8,[x22,#-8]`（`minor=2` 命中后 `ldur x8,[x22,#-8]`） |
| `fops->owner` | `+0x00` | `ldr x0,[x8]; bl try_module_get`；`cbz x8`（fops 为空）→ `-ENODEV` 路径 |
| `replace_fops` | — | `str x24,[x19,#0xe0]`（file->private_data）；`str x22,[x19,#0x28]`（file->f_op） |
| `fops->open` | `+0x60` | `ldr x8,[x22,#0x60]; cbz -> w22=0`（返回 0）；非空才 `blr` |
| `minor` 来源 | `inode->i_rdev & 0xfffff` | `ldr w8,[x0,#0x4c]; and w21,w8,#0xfffff` |
| `try_module_get` | `0xffffff80081d7588` | `cbz x0` → true；否则 `ldr [x0]`/`[x0,#0x318]` |
| `vfs_ioctl` | `0xffffff80082f1220` | `ldr x8,[x0,#0x28]; ldr x8,[x8,#0x48]; cbz` → `mov x19,#-0x19`（`-ENOTTY`） |
| `mmap_region` | `0xffffff80082a5088` | `ldr x8,[x25,#0x28]; str x25,[x24,#0xa0]; ldr x8,[x8,#0x58]; blr x8`（无空判） |

- 伪造链：`*(misc_list) = W+0x38`（F.list 成为表头第一个节点）→ `open("/dev/ashmem")`
  → `misc_open` 首次比较 `F.minor == 57` 即命中 → `replace_fops` 把 `file->f_op` 设成
  `T = W+0x40`、`fops->open == NULL` 返回 0 → 进 VFS 探针。
- 节点选择 `/dev/ashmem`（10:57）：`crw-rw-rw- root root`，`u:object_r:ashmem_device:s0`；
  平台策略 `plat_sepolicy.cil` 中 `base_typeattr_196`（= `domain` 去掉
  `untrusted_app_all/ephemeral_app/isolated_app/mediaprovider`）对 `ashmem_device:chr_file`
  有 `{ ioctl read write getattr lock append map open }`，`shell` 属于 `domain` 且不在排除集
  → DAC + SELinux 都放行（`/dev/ion` 是 0644 system，shell 打不开；y7s 用的是 ion，X27 不能照抄）。

## 1.3 触发链：`sched_setattr(tid, SCHED_NORMAL)` → `rt_mutex_adjust_pi`

| 步 | 地址 | 关键指令 / 语义 |
|---|---|---|
| 入口 | `0xffffff8008138160` `sched_setattr` → `0xffffff8008138180` `__sched_setscheduler` | `+0x8a0` 处唯一调用 `rt_mutex_adjust_pi` |
| adjust_pi | `0xffffff800817e270` | 读 `task->pi_blocked_on`(`+0x918`)；若 waiter 存在且 `waiter->prio(130) != task->prio(120)` → 走 chain |
| 调参 | `0xffffff800817e2d8..e308` | `chain(x0=task, w1=0, x2=0, x3=waiter->lock, x4=0, x5=task)` |
| chain | `0xffffff800817e320` | `sub sp,#0x80`；`x19=task, x24=lock, x25=waiter, x23=detect(0), x27=top_task(0)` |
| prio 比较 | `0xffffff800817e3dc` | `ldr w8,[x19,#0xa0]; ldr w9,[x25,#0x40]; cmp; b.ne e41c`（130≠120 → 不 bail） |
| trylock | `0xffffff800817e41c` | `_raw_spin_trylock(lock)`（`W+0x00`=0 → 成功）→ `e564` |
| 检查 | `0xffffff800817e56c..e588` | `cmp x24,x22(0)` 不等；`lock->owner(0) != task`；`tbnz w28,#0`（重排队）→ `e604` |
| top_waiter | `0xffffff800817e604` | `ldr x27,[x24,#0x10]` = leftmost = waiter；`[x27,#0x38]`==lock 校验 |
| 空树判 | `0xffffff800817e614` | `ldr x8,[x25]; cmp x8,x25`（`[W+0x80]`=pc≠waiter → 非空）→ 擦除 |
| rb_erase | `0xffffff800817e620` | `bl rb_erase_cached(waiter, lock+8)`；见 §1.1 表（`*(misc_list)=R`、`*(R)=pc`） |
| 重设 prio | `0xffffff800817e638` | `str w10,[x25,#0x40]`（=`[task+0xa0]`=120）；`str x11,[x25,#0x48]`（`[task+0x450]`） |
| 重插 | `0xffffff800817e6d4..e6f0` | `stp x8(0),xzr,[x25]`；`str xzr,[x25,#0x10]`；`str x25,[lock+8]`；`bl rb_insert_color_cached(waiter, lock+8, 1)` |
| rb_insert | `0xffffff80093078f8` | `tbz w2,#0` false → `str x0,[x1,#8]`（leftmost=waiter）；`cbz x9`（parent_color=0）→ `mov w8,#1; str [x0]` |
| 返回 | `0xffffff800817e6f4..e724` | unlock pi_lock、task refcount--、`lock->owner==0` → `eaf8` → `_raw_spin_unlock_irq(lock)`（`W+0x00` 归 0）→ 返回 0 |

- 自检代码：`src/g3_layout_x27.h` 的 `g3_apply_trigger_model()` / `g3_verify_post()`；
  CI `Host self-test` 输出 `PASS: X27 G3 layout B (T=W+0x40)` 与 21 个 fops 槽的
  `zero/nonzero`（红：`poll`/`fsync`/`fasync` 非零；其余全零）。

## 1.4 内核地址 / 栈地址泄露通道清点（只读 adb，shell uid 2000）

| 通道 | 结果 | 备注 |
|---|---|---|
| `perf_event_open` | **EACCES** | `perf_event_paranoid=3` → y7s 的 slide/SP 采样路线不可用 |
| `/proc/kallsyms`、`/proc/sys/kernel/kptr_restrict`、`dmesg_restrict` | Permission denied | SELinux/DAC 均拒 |
| `/proc/modules`、`/proc/net/{netlink,packet,unix,raw,udp,tcp}` 指针列 | 全部 0 | `kptr_restrict >= 1` 生效 |
| `/proc/net/ptype` | 仅符号名（`ip_rcv`/`llc_rcv`） | `%ps`，无地址 |
| `/proc/net/protocols` | module 列显示 `kernel` | 无地址 |
| `/sys/module/*/sections/*` | Permission denied | 0400 root |
| `/sys/kernel/debug`、`tracefs` | Permission denied | 已挂载但对 shell 全拒（`printk_formats` 等不可读） |
| `/proc/timer_list`、`/proc/sched_debug`、`/proc/vmallocinfo`、`/proc/iomem`、`/proc/misc` | Permission denied | — |
| `/proc/config.gz` | 可读（36021 B） | 仅配置，无地址 |
| `/proc/self/stack`、`/proc/self/wchan`、`/proc/self/stat`(29/30/35) | 拒绝 / `0` / `0 0 0` | — |
| pstore | 不存在 | — |
| `/sys/kernel/notes`、device-tree `kaslr-seed` | Permission denied | — |
| `/dev/kmsg` | `crw--w---- root system`，打开拒 | — |
| `logcat -b kernel` | 无 kernel ring（只有 main/system/crash） | logd 未转发内核日志 |
| `/proc/aed/*`、`/proc/debugdriver/*`、`/proc/pem`、`/proc/vivo_rsc/*`、`/sys/kernel/kme` | Permission denied | OEM 节点全部拒 |
| `/sys/kernel/vmcoreinfo` | 不存在 | — |
| `/sys/fs/pstore`、`/proc/pstore` | 不存在 | — |

结论：**本机 shell 侧目前没有找到任何可用的 KASLR slide 或内核栈地址泄露通道**；
S2（stamp 定位）与 S3/G4 在找到新泄露原语之前无法进行，只有不依赖任何内核指针的
S1 canary（`src/x27_canary.c`）能上机验证编排与 `-EADDRNOTAVAIL` 拒绝路径。

## 1.5 struct cred 复核（`sizeof == 0xB0`，含 vivo 扩展）

- `cred_init`：`kmem_cache_create(cred_jar, 0xb0, 0, 0x4042000, NULL)` → cred 大小 0xB0。
- `selinux_cred_prepare`：`ldr x8,[x1,#0x78]; kmemdup(...,0x18)` → `security @0x78`（`task_security_struct` 24 B）。
- `prepare_creds` / `prepare_kernel_cred`：`user @0x80`、`user_ns @0x88`、`group_info @0x90`；
  `stp xzr,xzr,[x19,#0x58]; stp xzr,xzr,[x19,#0x68]`（4 个 keyring 置 0）；`strb #1,[x19,#0x50]`（jit_keyring=1）；
  `str xzr,[x19,#0x78]`（security 置空后走 `security_prepare_creds`）。`memcpy 0xb0`。
- `put_cred_rcu`：`key_put` @0x58/0x60/0x68/0x70、`groups_free @0x90`、`free_uid @0x80`；
  `exit_creds`：`add x0,x8,#0x98; call_rcu` → `rcu @0x98..0xA8`。
- `commit_creds`：读 `user_ns @0x88`（`[x11,#0xc8]`、`[x11,#0xd4]` 两个 `user_namespace` 字段）;
  不碰 0x98/0xA8。
- **vivo 扩展 `cred+0xA8`**：`init_cred` 的重定位表里 `+0x80→0xa036ed0`（root_user）、
  `+0x88→0xa036d18`（init_user_ns）、`+0x90→0xa038518`（init_groups）、
  **`+0xA8→0xa06ac80`**。`0xa06ac80` 是 `rsc_native_time`（vivo rsc 每 uid 时间桶数组之一）；
  在 setuid 族系统调用（`0xffffff8008114f84`: `str x8,[x19,#0xa8]; bl commit_creds`）里按新
  uid 选桶写入（uid==0 → `rsc_native_time`）。伪造 root cred 时 `+0xA8` 必须填
  `0xa06ac80 + slide`（否则 vivo rsc 记账路径可能解引用 0）。读取该字段的代码尚未定位。
- `init_cred` 内容（Image）：`usage=4`；uid..fsgid/securebits=0；caps `+0x30/+0x38/+0x40 = 0x3fffffffff`，
  `+0x28/+0x48=0`；`+0xB0` 起已是下一个全局（`C_A_D`），即 cred 到 `0xA8+8=0xB0` 结束。
- 伪造 cred 参考值：`usage=0x40000000`、caps 全 `0x3fffffffff`、`security` 指向窗口内
  `task_security_struct{osid,sid=1}`（`SECINITSID_KERNEL`）、`user/root_user`、`user_ns/init_user_ns`、
  `group_info/init_groups`、`rcu=0`、`+0xA8=rsc_native_time`。

## 1.6 G4/VFS 侧的静态注意点

- 伪 fd 上 **禁止**：`mmap`（`f_op->mmap` 无空判 → BLR 0）、`poll/select/epoll`
  （`fops.poll=1`）、`fsync`（`fops.fsync=fake_lock`）；`O_ASYNC` 不能用（`fops.fasync=120`）。
- 安全：`close(fd)` 安全（`fops.release=0`）；`ioctl` 返回 `-ENOTTY`；`read` 返回 `-EINVAL`。
- 触发线程在 `sched_setattr` 返回后若再进入内核要注意 `cred+0xA8` 等 vivo 字段（见 §1.5）。

## 2. 未完成项 / 下一步

1. ~~运行时项 #11、#12~~ 已补测（见上表第 11、12 行）：shell 下 kallsyms/kptr/dmesg 全不可读，perf 被拒。
2. ~~栈窗几何~~ 已由静态逐帧推导给出（§1.1）；**运行时未验证**——perf 与 pstore 都不可用（§1.4 全部泄露通道清点）。
3. ~~`prepare_kernel_cred` 地址~~ 已定位（见上表 6c/6d/6e）。
4. ~~G3 槽位表~~ 已定为 layout B（`T=W+0x40`，触发后安全；§1.1/§1.3），host 自检与 canary 已在 CI 通过。
5. **阻塞项**：KASLR slide 与线程栈基址（= W）在设备上**没有任何已知的 shell 可读泄露通道**
   （§1.4）。S2 stamp / S3 G4 依赖这两个值，需要先找到新泄露原语（候选：arm64
   prefetch/缓存侧信道破 KASLR、vivo/msm 驱动 sysfs 节点里的 `%px`/原始地址打印、
   未暴露给 shell 但 SELinux 可放行的 OEM 节点）。在解决前只能上机跑不依赖内核指针的
   S1 canary（`src/x27_canary.c`；需单独确认后上机，可能触发崩溃/重启）。
6. 待上机：S1 canary（`src/x27_canary.c`）——EDEADLK ≤32 次 + IPv4 载体 `-1/EADDRNOTAVAIL`，
   不写 cred、不挂桥、不造内核指针。
7. 待查：cred+0xA8（vivo rsc 桶指针）的读取方；RW 别名通道（#9）；LKM 阶段需要与
   `4.14.117-perf+` 匹配的内核源码树 + X27 完整 kernel config
   （`MODVERSIONS=y`、`MODULE_SIG_FORCE=y`、`MODULE_SIG_SHA512=y` 需处理）。
