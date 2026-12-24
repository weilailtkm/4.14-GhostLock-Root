/* target_x27.h — vivo X27 (PD1838, SM6150, Linux 4.14.117-perf+, Android 10)
 *
 * Evidence base: docs/reference/device-x27.md (static recon from the device's
 * own boot.img -> Image -> vmlinux.elf, kallsyms rebuilt).
 *
 * Status legend:
 *   [VERIFIED]  disassembled on this device's vmlinux.elf (address/offset)
 *   [PENDING]   not measured yet on X27 — do not use until checked
 */
#ifndef TARGET_X27_H
#define TARGET_X27_H

#include <stdint.h>

/* ---- kernel identity ------------------------------------------------- */
#define X27_KERNEL_RELEASE          "4.14.117-perf+"
#define X27_KIMAGE_TEXT_BASE_STATIC 0xFFFFFF8008080000ULL /* [VERIFIED] text_offset 0x80000 */
#define X27_KASLR_SLIDE_ALIGN      0x200000ULL            /* arm64 4.14 default */

/* ---- task_struct offsets --------------------------------------------- */
#define X27_TASK_CRED_OFF          0x6A0ULL /* [VERIFIED] copy_creds / commit_creds */
#define X27_TASK_REAL_CRED_OFF     0x850ULL /* [VERIFIED] commit_creds stlr */
#define X27_TASK_FILES_OFF         0x860ULL /* [VERIFIED] exit_files */
#define X27_TASK_FILES_LOCK_OFF    0x8F0ULL /* [VERIFIED] exit_files */
#define X27_RQ_CURR_OFF            0x8F8ULL /* [VERIFIED] __schedule (within rq) */

/* ---- files / fdtable / struct file ----------------------------------- */
#define X27_FILES_FDT_OFF          0x20ULL  /* [VERIFIED] __alloc_fd */
#define X27_FILES_LOCK_OFF         0x80ULL  /* [VERIFIED] __alloc_fd: add x19,x0,#0x80 */
#define X27_FDT_FD_OFF             0x08ULL  /* [VERIFIED] do_dup2 */
#define X27_FDT_CLOSE_ON_EXEC_OFF  0x10ULL  /* [VERIFIED] do_dup2 */
#define X27_FDT_OPEN_FDS_OFF       0x18ULL  /* [VERIFIED] do_dup2 / __alloc_fd */
#define X27_FDT_MAX_FDS_OFF        0x00ULL  /* [VERIFIED] __alloc_fd ldr w25,[x26] */
#define X27_FILE_MNT_OFF           0x10ULL  /* [VERIFIED] do_dentry_open path */
#define X27_FILE_DENTRY_OFF        0x18ULL  /* [VERIFIED] do_dentry_open */
#define X27_FILE_INODE_OFF         0x20ULL  /* [VERIFIED] do_dentry_open str x21,[x19,#0x20] */
#define X27_FILE_FOP_OFF           0x28ULL  /* [VERIFIED] __fput */
#define X27_FILE_COUNT_OFF         0x38ULL  /* [VERIFIED] do_dup2 atomic inc */
#define X27_FOPS_RELEASE_OFF       0x70ULL  /* [VERIFIED] __fput ldr x8,[x8,#0x70] */

/* ---- key functions (addresses) --------------------------------------- */
/* commit_creds has NO kallsyms entry on this vendor build; located by
 * disassembly between copy_creds (0x81260d0) and set_security_override. */
#define X27_COMMIT_CREDS           0xFFFFFF8008126248ULL /* [VERIFIED by code] */
#define X27_PREPARE_CREDS          0xFFFFFF8008125F08ULL /* [VERIFIED] symbol */
#define X27_PREPARE_KERNEL_CRED    0xFFFFFF8008126580ULL /* [VERIFIED by code] kmem_cache_alloc(cred_jar); daemon==NULL branch uses init_cred */
#define X27_OVERRIDE_CREDS         0xFFFFFF80081264D0ULL /* [VERIFIED by code] sets current->cred, returns old */
#define X27_REVERT_CREDS           0xFFFFFF8008126500ULL /* [VERIFIED by code] */
#define X27_INIT_CRED              0xFFFFFF800A038520ULL /* [VERIFIED] prepare_kernel_cred(NULL) source */
#define X27_EXIT_FILES             0xFFFFFF80082FFD88ULL
#define X27___ALLOC_FD             0xFFFFFF80082FFDD8ULL
#define X27_DO_DUP2                0xFFFFFF8008300B88ULL
#define X27_DO_DENTRY_OPEN         0xFFFFFF80082D6BC8ULL
#define X27___FPUT                 0xFFFFFF80082DC820ULL
#define X27___SCHEDULE             0xFFFFFF8009318190ULL
#define X27_FIND_TASK_BY_PID_NS    0xFFFFFF8008120DB8ULL
#define X27_FUTEX_WAIT             0xFFFFFF80081D0D28ULL
#define X27_FUTEX_LOCK_PI          0xFFFFFF80081D2198ULL

/* ---- pidhash ---------------------------------------------------------- */
#define X27_PIDHASH_GOLDEN         0x61C8864680B583EBULL /* [VERIFIED] find_task_by_pid_ns */
#define X27_PID_HASH_PTR           0xFFFFFF800A2A21C8ULL /* [VERIFIED] pid_hash (pointer global) */
#define X27_PIDHASH_SHIFT          0xFFFFFF800A038314ULL /* [VERIFIED] pidhash_shift */

/* ---- SELinux ---------------------------------------------------------- */
#define X27_SELINUX_ENABLED        0xFFFFFF8009A50EB8ULL /* [VERIFIED] selinux_is_enabled */
#define X27_SELINUX_ENFORCING      0xFFFFFF8009A50EBCULL /* [VERIFIED] enforcing_setup */

/* ---- futex ------------------------------------------------------------ */
#define X27_FUTEX_WAIT_FRAME       0x130ULL /* [VERIFIED] futex_wait sub sp */
#define X27_FUTEX_LOCK_PI_FRAME    0x180ULL /* [VERIFIED] futex_lock_pi sub sp */
#define X27_FUTEX_HASHSIZE         0xFFFFFF800A00E180ULL /* [VERIFIED] futex_init store */

/* ---- stack-window geometry (static disassembly; runtime perf blocked) -- */
#define X27_S_FRAME_SIZE           0x140ULL /* vectors+0x408 sub sp,#0x140 */
#define X27_G3_W_SIZE              0x108ULL /* IPv4 MCAST_JOIN_SOURCE_GROUP copy */
#define X27_IPV4_W_DEPTH           0x210ULL /* W = E - 0x210 (do_ip_setsockopt) */
#define X27_WAITER_DEPTH           0x190ULL /* rt_mutex_waiter = E - 0x190 */
#define X27_WAITER_AT_W            0x080ULL /* waiter = W + 0x80, domain [0x80,0xD0) */
#define X27_DO_FUTEX_FRAME         0x1F0ULL /* contains inlined requeue-pi */
#define X27_DO_FUTEX_Q_OFF         0x058ULL /* futex_q local: do_futex sp+0x58 */
#define X27_DO_FUTEX_WAITER_OFF    0x0D0ULL /* rt_mutex_waiter: do_futex sp+0xd0 */
#define X27_SYS_FUTEX_FRAME        0x070ULL
#define X27_SYS_SETSOCKOPT_FRAME   0x050ULL
#define X27_SOCK_COMMON_SS_FRAME   0x010ULL
#define X27_UDP_SETSOCKOPT_FRAME   0x010ULL
#define X27_IP_SETSOCKOPT_FRAME    0x030ULL
#define X27_DO_IP_SETSOCKOPT_FRAME 0x190ULL
#define X27_DO_IP_COPY_BUF_OFF     0x020ULL /* do_ip_setsockopt sp+0x20 */

/* ---- pending (stage 03) ---------------------------------------------- */
/* RW alias channel, new slot table for X27 (waiter at W+0x80 overlaps the Y7s
 * F/T layout): see device-x27.md §1.1/§2. */

#endif /* TARGET_X27_H */
