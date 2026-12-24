/* x27_measure.c — read-only stack-window instrument for vivo X27 (4.14.117).
 *
 * Samples the calling thread's kernel IP/SP with perf_event_open(2) while it
 * issues one chosen syscall in a tight loop, and prints a histogram of
 * (kernel IP, SP-in-page).  No kernel memory is written; the syscalls are
 * called with zeroed arguments so they fail early (-EADDRNOTAVAIL / -EINVAL).
 *
 * Modes:
 *   ipv4      setsockopt(AF_INET  udp, IPPROTO_IP,   46 MCAST_JOIN_SOURCE_GROUP, 0x108)
 *   ipv6      setsockopt(AF_INET6 udp, IPPROTO_IPV6, 46 MCAST_JOIN_SOURCE_GROUP, 0x108)
 *   adjtimex  syscall(__NR_adjtimex, &zero_timex)
 *   futex     syscall(__NR_futex, &uaddr, FUTEX_WAIT_PRIVATE, 0, &ts0)
 *
 * Output: for each kernel IP seen (top N by count) -> count, SP in-page range.
 * The slide is derived offline: runtime_ip - static_ip must be 2MB-aligned
 * and identical across all matched functions.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/futex.h>
#include <linux/perf_event.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/timex.h>
#include <time.h>
#include <unistd.h>

#ifndef SYS_adjtimex
#define SYS_adjtimex __NR_adjtimex
#endif

static long perf_open(struct perf_event_attr *a)
{
    return syscall(__NR_perf_event_open, a, 0, -1, -1, 0);
}

struct ipstat {
    uint64_t ip;
    uint64_t cnt;
    uint64_t sp_min, sp_max;
    uint64_t pc; /* last PC reg (same as ip usually) */
};

static int cmp_cnt(const void *a, const void *b)
{
    const struct ipstat *x = a, *y = b;
    return (x->cnt < y->cnt) - (x->cnt > y->cnt);
}

int main(int argc, char **argv)
{
    const char *mode = "ipv4";
    uint64_t wall_ms = 4000;
    int iters = 200000, topn = 40;
    int i;
    struct perf_event_attr a;
    int fd;
    size_t pgsz;
    void *ring;
    volatile struct perf_event_mmap_page *mp;
    unsigned char *base;
    uint64_t mask, tail = 0;
    int sock4 = -1, sock6 = -1;
    unsigned char buf[264];
    struct timex tx;
    uint32_t uaddr = 0;
    uint32_t self_tid = (uint32_t)syscall(SYS_gettid);
    uint32_t self_pid = (uint32_t)getpid();
    uint64_t total = 0, ktotal = 0;
    struct ipstat hist[512];
    int nh = 0, k;
    uint64_t t0, wall = 0;

    for (i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--mode") && i + 1 < argc) mode = argv[++i];
        else if (!strcmp(argv[i], "--ms") && i + 1 < argc) wall_ms = strtoull(argv[++i], NULL, 0);
        else if (!strcmp(argv[i], "--iters") && i + 1 < argc) iters = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--top") && i + 1 < argc) topn = atoi(argv[++i]);
    }

    memset(&a, 0, sizeof(a));
    a.size = sizeof(a);
    a.type = PERF_TYPE_SOFTWARE;
    a.config = PERF_COUNT_SW_CPU_CLOCK;
    a.sample_period = 10000;
    a.sample_type = PERF_SAMPLE_IP | PERF_SAMPLE_TID | PERF_SAMPLE_REGS_INTR;
    a.sample_regs_intr = (1ULL << 31 /*SP*/) | (1ULL << 32 /*PC*/);
    a.exclude_kernel = 0;
    a.exclude_user = 1;
    a.watermark = 1;
    a.wakeup_watermark = 1;

    fd = (int)perf_open(&a);
    if (fd < 0) {
        printf("perf_event_open failed: errno=%d (%s)\n", errno, strerror(errno));
        return 1;
    }
    pgsz = (size_t)sysconf(_SC_PAGESIZE);
    ring = mmap(NULL, 3 * pgsz, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (ring == MAP_FAILED) {
        printf("mmap failed errno=%d\n", errno);
        return 1;
    }
    mp = (volatile struct perf_event_mmap_page *)ring;
    base = (unsigned char *)ring + pgsz;
    mask = 2 * pgsz - 1;

    memset(buf, 0, sizeof(buf));
    memset(&tx, 0, sizeof(tx));
    if (!strcmp(mode, "ipv4")) sock4 = socket(AF_INET, SOCK_DGRAM, 0);
    if (!strcmp(mode, "ipv6")) sock6 = socket(AF_INET6, SOCK_DGRAM, 0);
    printf("mode=%s tid=%u pid=%u perf_fd=%d\n", mode, self_tid, self_pid, fd);

    { struct timespec ts0; clock_gettime(CLOCK_MONOTONIC, &ts0);
      t0 = (uint64_t)ts0.tv_sec * 1000ULL + (uint64_t)ts0.tv_nsec / 1000000ULL; }

    for (i = 0; i < iters; i++) {
        uint64_t head;
        struct timespec tsn;
        int rc; errno = 0;
        if ((i & 63) == 0) {
            clock_gettime(CLOCK_MONOTONIC, &tsn);
            wall = (uint64_t)tsn.tv_sec * 1000ULL + (uint64_t)tsn.tv_nsec / 1000000ULL - t0;
            if (wall > wall_ms) break;
        }
        if (!strcmp(mode, "ipv4")) {
            rc = sock4 < 0 ? -1 : setsockopt(sock4, IPPROTO_IP, 46, buf, sizeof(buf));
        } else if (!strcmp(mode, "ipv6")) {
            rc = sock6 < 0 ? -1 : setsockopt(sock6, IPPROTO_IPV6, 46, buf, sizeof(buf));
        } else if (!strcmp(mode, "adjtimex")) {
            rc = (int)syscall(SYS_adjtimex, &tx);
        } else if (!strcmp(mode, "futex")) {
            struct timespec zto = {0, 0};
            rc = (int)syscall(__NR_futex, &uaddr, FUTEX_WAIT_PRIVATE, 1, &zto, 0, 0);
        } else {
            printf("unknown mode\n"); return 2;
        }
        if (rc == 0) { /* expected failure only */ }

        __sync_synchronize();
        head = mp->data_head;
        __sync_synchronize();
        while (tail != head) {
            uint64_t off = tail & mask;
            unsigned char rec[64];
            size_t first = 2 * pgsz - (size_t)off;
            uint32_t rtype; uint16_t rsize;
            if (first > sizeof(rec)) first = sizeof(rec);
            memcpy(rec, base + off, first);
            if (first < sizeof(rec)) memcpy(rec + first, base, sizeof(rec) - first);
            memcpy(&rtype, rec + 0, 4);
            memcpy(&rsize, rec + 6, 2);
            if (rsize < 8 || rsize > sizeof(rec)) break;
            total++;
            if (rtype == PERF_RECORD_SAMPLE && rsize >= 48) {
                uint64_t ip, tidw, abi, sp;
                memcpy(&ip, rec + 8, 8);
                memcpy(&tidw, rec + 16, 8);
                memcpy(&abi, rec + 24, 8);
                memcpy(&sp, rec + 32, 8);
                if ((uint32_t)(tidw & 0xffffffffu) == self_pid &&
                    (uint32_t)(tidw >> 32) == self_tid && abi == 2 &&
                    ip >= 0xffffff8000000000ULL) {
                    ktotal++;
                    for (k = 0; k < nh; k++)
                        if (hist[k].ip == ip) break;
                    if (k == nh) {
                        if (nh < (int)(sizeof(hist) / sizeof(hist[0]))) {
                            hist[nh].ip = ip; hist[nh].cnt = 0;
                            hist[nh].sp_min = ~0ULL; hist[nh].sp_max = 0;
                            nh++;
                        } else k = -1;
                    }
                    if (k >= 0) {
                        hist[k].cnt++;
                        if (sp < hist[k].sp_min) hist[k].sp_min = sp;
                        if (sp > hist[k].sp_max) hist[k].sp_max = sp;
                    }
                }
            }
            tail += rsize;
        }
        mp->data_tail = tail;
    }

    if (sock4 >= 0) close(sock4);
    if (sock6 >= 0) close(sock6);
    munmap(ring, 3 * pgsz);
    ioctl(fd, PERF_EVENT_IOC_DISABLE, 0);
    close(fd);

    qsort(hist, nh, sizeof(hist[0]), cmp_cnt);
    printf("iters=%d wall_ms=%llu records=%llu kernel_samples=%llu unique_ip=%d\n",
           i, (unsigned long long)wall, (unsigned long long)total,
           (unsigned long long)ktotal, nh);
    printf("hist (count ip sp_min..sp_max) top=%d:/n", topn);
    for (k = 0; k < nh && k < topn; k++) {
        printf("%7llu  %#018llx  sp=%#018llx..%#018llx  inpage=%#llx..%#llx\n",
               (unsigned long long)hist[k].cnt,
               (unsigned long long)hist[k].ip,
               (unsigned long long)hist[k].sp_min,
               (unsigned long long)hist[k].sp_max,
               (unsigned long long)(hist[k].sp_min & 0x3fffULL),
               (unsigned long long)(hist[k].sp_max & 0x3fffULL));
    }
    return 0;
}
