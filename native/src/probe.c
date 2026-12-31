#include "kit.h"

static void dump_file(const char *path) {
    char buf[512];
    int fd = open(path, O_RDONLY);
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
    int fd = open(path, O_RDONLY);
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
    int fd = open(path, O_RDWR);
    if (fd >= 0) {
        out_printf("%-34s rw-ok\n", path);
        close(fd);
        return;
    }
    int rw = errno;
    fd = open(path, O_RDONLY);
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
    return 0;
}
