#include "kit.h"

static void dump_file(const char *path) {
    char buf[512];
    int fd = open(path, O_RDONLY | O_NONBLOCK);
    if (fd < 0) {
        out_printf("%-34s <open: %s>\n", path, strerror(errno));
        return;
    }
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) {
        out_printf("%-34s <read: %s>\n", path, n < 0 ? strerror(errno) : "empty");
        return;
    }
    buf[n] = 0;
    char *nl = strchr(buf, '\n');
    if (nl) *nl = 0;
    out_printf("%-34s %s\n", path, buf);
}

static void dump_key(const char *path, const char *key) {
    int fd = open(path, O_RDONLY | O_NONBLOCK);
    if (fd < 0) {
        out_printf("%-34s <open: %s>\n", key, strerror(errno));
        return;
    }
    char buf[8192];
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) {
        out_printf("%-34s <read: %s>\n", key, strerror(errno));
        return;
    }
    buf[n] = 0;
    size_t kl = strlen(key);
    char *p = buf;
    while (p && *p) {
        char *nl = strchr(p, '\n');
        if (nl) *nl = 0;
        if (strncmp(p, key, kl) == 0 && p[kl] == ':') {
            char *v = p + kl + 1;
            while (*v == ' ' || *v == '\t') v++;
            out_printf("%-34s %s\n", key, v);
            return;
        }
        p = nl ? nl + 1 : NULL;
    }
    out_printf("%-34s <not found>\n", key);
}

static void node_state(const char *path) {
    struct stat st;
    if (stat(path, &st) != 0) {
        out_printf("%-34s <absent>\n", path);
        return;
    }
    out_printf("%-34s mode=%04o uid=%u gid=%u\n", path,
               (unsigned)(st.st_mode & 07777), (unsigned)st.st_uid, (unsigned)st.st_gid);
}

static void open_state(const char *path) {
    int fd = open(path, O_RDWR | O_NONBLOCK);
    if (fd >= 0) {
        out_printf("%-34s rw-ok\n", path);
        close(fd);
        return;
    }
    int rw = errno;
    fd = open(path, O_RDONLY | O_NONBLOCK);
    if (fd >= 0) {
        out_printf("%-34s ro-ok rw-denied(%s)\n", path, strerror(rw));
        close(fd);
        return;
    }
    out_printf("%-34s denied rw=%s ro=%s\n", path, strerror(rw), strerror(errno));
}

static int check_scm_rights(void) {
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) != 0) {
        out_printf("%-34s failed: %s\n", "socketpair(AF_UNIX,SOCK_DGRAM)", strerror(errno));
        return -1;
    }
    int fd = open("/dev/null", O_RDONLY);
    char data = 'x';
    char cbuf[CMSG_SPACE(sizeof(int))];
    struct iovec iov = { &data, 1 };
    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    memset(cbuf, 0, sizeof(cbuf));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf;
    msg.msg_controllen = sizeof(cbuf);
    struct cmsghdr *c = CMSG_FIRSTHDR(&msg);
    c->cmsg_level = SOL_SOCKET;
    c->cmsg_type = SCM_RIGHTS;
    c->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(c), &fd, sizeof(int));
    ssize_t s = sendmsg(sv[0], &msg, 0);
    out_printf("%-34s %s\n", "sendmsg(SCM_RIGHTS)", s == 1 ? "ok" : strerror(errno));
    char rb[8];
    char rcb[64];
    struct iovec riov = { rb, sizeof(rb) };
    struct msghdr rmsg;
    memset(&rmsg, 0, sizeof(rmsg));
    memset(rcb, 0, sizeof(rcb));
    rmsg.msg_iov = &riov;
    rmsg.msg_iovlen = 1;
    rmsg.msg_control = rcb;
    rmsg.msg_controllen = sizeof(rcb);
    ssize_t r = recvmsg(sv[1], &rmsg, 0);
    out_printf("%-34s %s\n", "recvmsg(SCM_RIGHTS)", r >= 0 ? "ok" : strerror(errno));
    ssize_t p = recvmsg(sv[1], &rmsg, MSG_PEEK | MSG_DONTWAIT);
    out_printf("%-34s %s\n", "recvmsg(MSG_PEEK|DONTWAIT)", p >= 0 ? "ok" : strerror(errno));
    close(fd);
    close(sv[0]);
    close(sv[1]);
    return 0;
}

int cmd_probe(int argc, char **argv) {
    struct utsname u;
    out_printf("uid=%d euid=%d gid=%d pid=%d\n", (int)getuid(), (int)geteuid(), (int)getgid(), (int)getpid());
    if (uname(&u) == 0) {
        out_printf("release=%s\n", u.release);
        out_printf("version=%s\n", u.version);
        out_printf("machine=%s\n", u.machine);
    }
    dump_file("/proc/self/attr/current");
    dump_file("/proc/sys/kernel/randomize_va_space");
    dump_file("/proc/sys/kernel/kptr_restrict");
    dump_file("/proc/sys/kernel/dmesg_restrict");
    dump_file("/proc/sys/kernel/perf_event_paranoid");
    dump_file("/proc/sys/kernel/yama/ptrace_scope");
    node_state("/dev/binder");
    node_state("/dev/ashmem");
    node_state("/dev/tun");
    node_state("/dev/kgsl-3d0");
    node_state("/dev/hidraw0");
    check_scm_rights();
    out_printf("--- capability and kallsyms ---\n");
    dump_key("/proc/self/status", "CapEff");
    dump_key("/proc/self/status", "CapPrm");
    dump_key("/proc/self/status", "Seccomp");
    dump_key("/proc/self/status", "NoNewPrivs");
    dump_file("/proc/kallsyms");
    dump_file("/proc/net/unix");
    out_printf("--- device open ---\n");
    open_state("/dev/kgsl-3d0");
    open_state("/dev/binder");
    open_state("/dev/ashmem");
    open_state("/dev/tun");
    out_printf("--- kgsl surface ---\n");
    dump_file("/sys/class/kgsl/kgsl-3d0/gpu_model");
    dump_file("/sys/class/kgsl/kgsl-3d0/gpu_busy_percentage");
    dump_file("/sys/class/kgsl/kgsl-3d0/gpuclk");
    dump_file("/sys/class/kgsl/kgsl-3d0/dev");
    dump_file("/sys/class/kgsl/kgsl-3d0/device/driver/module/version");
    dump_file("/sys/class/kgsl/kgsl-3d0/pwrscale/trustzone/gpu_freq_table");
    dump_file("/sys/fs/selinux/enforce");
    out_printf("--- kernel text surfaces ---\n");
    dump_file("/proc/version");
    dump_file("/proc/cmdline");
    dump_file("/proc/modules");
    dump_file("/proc/config.gz");
    dump_file("/proc/slabinfo");
    dump_file("/proc/timer_list");
    dump_file("/proc/sched_debug");
    dump_file("/proc/iomem");
    dump_file("/proc/kmsg");
    return 0;
}

static void scan_nodes(const char *dir) {
    DIR *d = opendir(dir);
    if (!d) {
        out_printf("opendir %s failed: %s\n", dir, strerror(errno));
        return;
    }
    out_printf("%-24s %-5s %-5s %-5s %-5s %s\n", "node", "type", "mode", "uid", "gid", "open");
    struct dirent *e;
    int total = 0;
    int rw = 0;
    int ro = 0;
    while ((e = readdir(d)) != NULL) {
        if (e->d_name[0] == '.') continue;
        char p[512];
        snprintf(p, sizeof(p), "%s/%s", dir, e->d_name);
        struct stat st;
        if (lstat(p, &st) != 0) continue;
        if (!S_ISCHR(st.st_mode) && !S_ISBLK(st.st_mode)) continue;
        total++;
        int fd = open(p, O_RDWR | O_NONBLOCK);
        const char *mark;
        if (fd >= 0) {
            mark = "rw";
            rw++;
            close(fd);
        } else {
            fd = open(p, O_RDONLY | O_NONBLOCK);
            if (fd >= 0) {
                mark = "ro";
                ro++;
                close(fd);
            } else {
                mark = "no";
            }
        }
        out_printf("%-24s %-5s %04o  %-5u %-5u %s\n", e->d_name,
                   S_ISCHR(st.st_mode) ? "chr" : "blk",
                   (unsigned)(st.st_mode & 07777), (unsigned)st.st_uid, (unsigned)st.st_gid, mark);
    }
    closedir(d);
    out_printf("total=%d rw=%d ro=%d no=%d\n", total, rw, ro, total - rw - ro);
}

int cmd_scan(int argc, char **argv) {
    out_printf("node scan begin\n");
    scan_nodes("/dev");
    scan_nodes("/dev/snd");
    scan_nodes("/dev/graphics");
    scan_nodes("/dev/block");
    return 0;
}

static const char *g_matrix[] = {
    "/proc/kallsyms",
    "/proc/config.gz",
    "/proc/modules",
    "/proc/version",
    "/proc/cmdline",
    "/proc/slabinfo",
    "/proc/timer_list",
    "/proc/sched_debug",
    "/proc/interrupts",
    "/proc/iomem",
    "/proc/kmsg",
    "/proc/buddyinfo",
    "/proc/zoneinfo",
    "/proc/vmallocinfo",
    "/proc/pagetypeinfo",
    "/proc/softirqs",
    "/proc/lockdep",
    "/proc/keys",
    "/proc/sys/kernel/randomize_va_space",
    "/proc/sys/kernel/kptr_restrict",
    "/proc/sys/kernel/dmesg_restrict",
    "/proc/sys/kernel/perf_event_paranoid",
    "/proc/sys/kernel/panic_on_oops",
    "/proc/sys/vm/mmap_min_addr",
    "/proc/sys/vm/panic_on_oom",
    "/proc/sys/net/core/rmem_max",
    "/sys/fs/selinux/enforce",
    "/sys/fs/selinux/policy",
    "/sys/fs/selinux/booleans",
    "/sys/kernel/debug",
    "/sys/kernel/tracing",
    "/sys/class/kgsl",
    "/sys/class/kgsl/kgsl-3d0",
    "/sys/module/kgsl",
    "/sys/module/binder",
    "/sys/module/ashmem",
    "/sys/devices/system/cpu/online",
    "/sys/block",
    "/proc/device-tree",
    "/proc/device-tree/model",
    "/proc/device-tree/compatible",
    NULL
};

int cmd_matrix(int argc, char **argv) {
    out_printf("path access matrix (P=open ok, listed first bytes)\n");
    for (int i = 0; g_matrix[i]; i++) {
        const char *p = g_matrix[i];
        struct stat st;
        if (stat(p, &st) != 0) {
            out_printf("P %-46s <stat: %s>\n", p, strerror(errno));
            continue;
        }
        if (S_ISDIR(st.st_mode)) {
            DIR *d = opendir(p);
            if (!d) {
                out_printf("D %-46s <opendir: %s>\n", p, strerror(errno));
                continue;
            }
            int n = 0;
            struct dirent *e;
            while ((e = readdir(d)) != NULL) {
                if (e->d_name[0] == '.') continue;
                n++;
            }
            closedir(d);
            out_printf("D %-46s ok entries~%d\n", p, n);
            continue;
        }
        int fd = open(p, O_RDONLY);
        if (fd < 0) {
            out_printf("F %-46s <open: %s>\n", p, strerror(errno));
            continue;
        }
        char b[96];
        ssize_t n = read(fd, b, sizeof(b) - 1);
        close(fd);
        if (n <= 0) {
            out_printf("F %-46s <read: %s>\n", p, n < 0 ? strerror(errno) : "empty");
            continue;
        }
        b[n] = 0;
        for (ssize_t k = 0; k < n; k++) {
            if (b[k] == '\n' || b[k] == '\r' || b[k] == '\t') b[k] = ' ';
        }
        out_printf("F %-46s ok [%s]\n", p, b);
    }
    return 0;
}

struct binder_version {
    int32_t protocol_version;
};

struct binder_write_read {
    int64_t write_size;
    int64_t write_consumed;
    uint64_t write_buffer;
    int64_t read_size;
    int64_t read_consumed;
    uint64_t read_buffer;
};

#define BINDER_VERSION_CODE 0xC0046209
#define BINDER_WRITE_READ_CODE 0xC0306201
#define BC_ENTER_LOOPER 0x0000630cU
#define BC_EXIT_LOOPER 0x0000630dU

int cmd_binder(int argc, char **argv) {
    out_printf("binder probe\n");
    int fd = open("/dev/binder", O_RDWR | O_NONBLOCK);
    if (fd < 0) {
        out_printf("open /dev/binder failed: %s\n", strerror(errno));
        return 0;
    }
    out_printf("open /dev/binder ok\n");
    struct binder_version v;
    memset(&v, 0, sizeof(v));
    int r = ioctl(fd, BINDER_VERSION_CODE, &v);
    if (r == 0) {
        out_printf("BINDER_VERSION ok protocol=%d\n", (int)v.protocol_version);
    } else {
        out_printf("BINDER_VERSION failed: %s\n", strerror(errno));
    }
    size_t msz = 128 * 1024;
    unsigned char *map = (unsigned char *)mmap(NULL, msz, PROT_READ, MAP_PRIVATE, fd, 0);
    if (map == MAP_FAILED) {
        out_printf("mmap binder failed: %s\n", strerror(errno));
        close(fd);
        return 0;
    }
    out_printf("mmap binder ok size=%zu\n", msz);

    struct binder_write_read bwr;
    memset(&bwr, 0, sizeof(bwr));
    errno = 0;
    int r0 = ioctl(fd, BINDER_WRITE_READ_CODE, &bwr);
    out_printf("BWR empty ret=%d errno=%s\n", r0, r0 < 0 ? strerror(errno) : "none");

    uint32_t wb[2];
    wb[0] = BC_ENTER_LOOPER;
    memset(&bwr, 0, sizeof(bwr));
    bwr.write_size = 4;
    bwr.write_buffer = (uint64_t)(uintptr_t)wb;
    bwr.read_size = 0;
    bwr.read_buffer = 0;
    errno = 0;
    int r1 = ioctl(fd, BINDER_WRITE_READ_CODE, &bwr);
    out_printf("BWR enter_looper(write-only) ret=%d errno=%s write_consumed=%lld\n",
               r1, r1 < 0 ? strerror(errno) : "none", (long long)bwr.write_consumed);

    unsigned char *rbuf = (unsigned char *)malloc(65536);
    if (rbuf) {
        memset(rbuf, 0, 65536);
        memset(&bwr, 0, sizeof(bwr));
        bwr.read_size = 65536;
        bwr.read_buffer = (uint64_t)(uintptr_t)rbuf;
        errno = 0;
        int r3 = ioctl(fd, BINDER_WRITE_READ_CODE, &bwr);
        out_printf("BWR read-only(heap) ret=%d errno=%s read_consumed=%lld\n",
                   r3, r3 < 0 ? strerror(errno) : "none", (long long)bwr.read_consumed);
        memset(&bwr, 0, sizeof(bwr));
        bwr.read_size = 128 * 1024;
        bwr.read_buffer = (uint64_t)(uintptr_t)map;
        errno = 0;
        int r4 = ioctl(fd, BINDER_WRITE_READ_CODE, &bwr);
        out_printf("BWR read-only(mmap) ret=%d errno=%s read_consumed=%lld\n",
                   r4, r4 < 0 ? strerror(errno) : "none", (long long)bwr.read_consumed);
        free(rbuf);
    }

    wb[0] = BC_EXIT_LOOPER;
    memset(&bwr, 0, sizeof(bwr));
    bwr.write_size = 4;
    bwr.write_buffer = (uint64_t)(uintptr_t)wb;
    bwr.read_size = 0;
    bwr.read_buffer = 0;
    errno = 0;
    int r2 = ioctl(fd, BINDER_WRITE_READ_CODE, &bwr);
    out_printf("BWR exit_looper ret=%d errno=%s write_consumed=%lld\n",
               r2, r2 < 0 ? strerror(errno) : "none", (long long)bwr.write_consumed);

    munmap(map, msz);
    close(fd);
    return 0;
}

struct kgsl_version {
    uint32_t drv_major;
    uint32_t drv_minor;
    uint32_t dev_major;
    uint32_t dev_minor;
};

struct kgsl_devprops {
    uint32_t type;
    uint32_t pad;
    void *value;
    size_t size;
};

#define KGSL_IOCTL_GET_VERSION _IOWR(0x09, 0x00, struct kgsl_version)
#define KGSL_IOCTL_GET_FLAGS _IOR(0x09, 0x01, unsigned int)
#define KGSL_IOCTL_DEVICE_GETPROPERTY _IOWR(0x09, 0x02, struct kgsl_devprops)

int cmd_kgsl(int argc, char **argv) {
    out_printf("kgsl probe\n");
    int fd = open("/dev/kgsl-3d0", O_RDWR | O_NONBLOCK);
    if (fd < 0) {
        out_printf("open /dev/kgsl-3d0 failed: %s\n", strerror(errno));
        return 0;
    }
    out_printf("open /dev/kgsl-3d0 ok\n");
    {
        struct kgsl_version kv;
        memset(&kv, 0, sizeof(kv));
        errno = 0;
        int r = ioctl(fd, KGSL_IOCTL_GET_VERSION, &kv);
        if (r == 0) {
            out_printf("ioctl GET_VERSION ok drv=%u.%u dev=%u.%u\n", kv.drv_major, kv.drv_minor, kv.dev_major, kv.dev_minor);
        } else {
            out_printf("ioctl GET_VERSION ret=%d errno=%s\n", r, strerror(errno));
        }
        unsigned int flags = 0;
        errno = 0;
        r = ioctl(fd, KGSL_IOCTL_GET_FLAGS, &flags);
        if (r == 0) {
            out_printf("ioctl GET_FLAGS ok flags=0x%08x\n", flags);
        } else {
            out_printf("ioctl GET_FLAGS ret=%d errno=%s\n", r, strerror(errno));
        }
        static const struct { unsigned int type; const char *name; } props[] = {
            { 1, "DEVICE_INFO" },
            { 6, "MMU_ENABLE" },
            { 7, "INTERRUPT_WAITS" },
            { 8, "VERSION" },
            { 9, "GPU_RESET_STAT" },
            { 12, "UCHE_GMEM_VADDR" },
            { 13, "SP_GENERIC_MEM" },
            { 14, "UCODE_VERSION" },
            { 15, "GPMU_VERSION" },
            { 16, "GPU_MODEL" },
            { 17, "GPU_REVISION" },
            { 18, "GPU_ID" },
            { 0, NULL }
        };
        unsigned char buf[128];
        for (int i = 0; props[i].name; i++) {
            struct kgsl_devprops gp;
            memset(&gp, 0, sizeof(gp));
            memset(buf, 0, sizeof(buf));
            gp.type = props[i].type;
            gp.value = buf;
            gp.size = sizeof(buf);
            errno = 0;
            r = ioctl(fd, KGSL_IOCTL_DEVICE_GETPROPERTY, &gp);
            if (r == 0) {
                out_printf("prop %-18s ok size=%zu bytes=%02x%02x%02x%02x %02x%02x%02x%02x\n",
                           props[i].name, gp.size, buf[0], buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7]);
            } else {
                out_printf("prop %-18s ret=%d errno=%s\n", props[i].name, r, strerror(errno));
            }
        }
    }
    close(fd);
    const char *paths[] = {
        "/sys/class/kgsl",
        "/sys/class/kgsl/kgsl-3d0",
        "/sys/class/kgsl/kgsl-3d0/gpu_model",
        "/sys/class/kgsl/kgsl-3d0/dev",
        "/sys/class/kgsl/kgsl-3d0/kgsl_version",
        "/sys/module/kgsl",
        "/proc/device-tree/model",
        "/proc/device-tree/compatible",
        "/proc/device-tree/qcom,kgsl-3d0",
        "/proc/device-tree/qcom,kgsl-3d0/compatible",
        NULL
    };
    for (int i = 0; paths[i]; i++) {
        struct stat st;
        if (stat(paths[i], &st) != 0) {
            out_printf("%-46s <stat: %s>\n", paths[i], strerror(errno));
            continue;
        }
        if (S_ISDIR(st.st_mode)) {
            DIR *d = opendir(paths[i]);
            if (!d) {
                out_printf("%-46s <opendir: %s>\n", paths[i], strerror(errno));
                continue;
            }
            int n = 0;
            struct dirent *e;
            while ((e = readdir(d)) != NULL) {
                if (e->d_name[0] == '.') continue;
                n++;
            }
            closedir(d);
            out_printf("%-46s dir entries~%d\n", paths[i], n);
            continue;
        }
        dump_file(paths[i]);
    }
    return 0;
}
