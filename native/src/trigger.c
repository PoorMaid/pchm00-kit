#include "kit.h"
#include <stddef.h>
#include <sys/resource.h>
#include <sys/un.h>

struct pump_ctx {
    volatile int stop;
    volatile long sent;
    volatile long eagain;
    volatile long eperm;
    volatile long other;
};

struct conn_ctx {
    volatile int stop;
    volatile long ok;
    volatile long fail;
    volatile long bind_fail;
};

static int send_fd(int s, int fd) {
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
    memcpy(CMSG_DATA(c), &fd, sizeof(fd));
    return (int)sendmsg(s, &msg, MSG_DONTWAIT);
}

static int drain_one(int s) {
    char data;
    char cbuf[64];
    struct iovec iov = { &data, 1 };
    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    memset(cbuf, 0, sizeof(cbuf));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf;
    msg.msg_controllen = sizeof(cbuf);
    return (int)recvmsg(s, &msg, MSG_DONTWAIT);
}

static void pin_cpu(int cpu) {
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(cpu, &set);
    sched_setaffinity(0, sizeof(set), &set);
}

static int count_unix(void) {
    int fd = open("/proc/net/unix", O_RDONLY);
    if (fd < 0) return -1;
    char buf[4096];
    ssize_t n;
    int lines = 0;
    while ((n = read(fd, buf, sizeof(buf))) > 0) {
        for (ssize_t i = 0; i < n; i++) {
            if (buf[i] == '\n') lines++;
        }
    }
    close(fd);
    return lines > 0 ? lines - 1 : 0;
}

static void *pump(void *arg) {
    struct pump_ctx *c = (struct pump_ctx *)arg;
    int fd = open("/dev/null", O_RDONLY);
    if (fd < 0) return NULL;
    while (!c->stop) {
        int sv[2];
        if (socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) != 0) break;
        for (int i = 0; i < 32; i++) {
            if (send_fd(sv[0], fd) < 0) {
                int e = errno;
                if (e == EAGAIN || e == EWOULDBLOCK) c->eagain++;
                else if (e == EPERM || e == EACCES) c->eperm++;
                else c->other++;
                drain_one(sv[1]);
                break;
            }
            c->sent++;
        }
        close(sv[0]);
        close(sv[1]);
    }
    close(fd);
    return NULL;
}

static void *conn_racer(void *arg) {
    struct conn_ctx *c = (struct conn_ctx *)arg;
    unsigned seq = 0;
    while (!c->stop) {
        int l = socket(AF_UNIX, SOCK_STREAM, 0);
        if (l < 0) break;
        char name[32];
        snprintf(name, sizeof(name), "gcr%u_%u", (unsigned)getpid(), seq++ & 1023);
        struct sockaddr_un a;
        memset(&a, 0, sizeof(a));
        a.sun_family = AF_UNIX;
        a.sun_path[0] = 0;
        memcpy(a.sun_path + 1, name, strlen(name));
        socklen_t al = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1 + strlen(name));
        if (bind(l, (struct sockaddr *)&a, al) != 0) {
            c->bind_fail++;
            close(l);
            continue;
        }
        listen(l, 4);
        int cl = socket(AF_UNIX, SOCK_STREAM, 0);
        if (cl >= 0) {
            if (connect(cl, (struct sockaddr *)&a, al) == 0) c->ok++;
            else c->fail++;
            close(cl);
        } else {
            c->fail++;
        }
        close(l);
    }
    return NULL;
}

int cmd_trigger(int argc, char **argv) {
    long rounds = argc > 1 ? atol(argv[1]) : 20000;
    int npump = argc > 2 ? atoi(argv[2]) : 2;
    int nconn = argc > 3 ? atoi(argv[3]) : 2;
    if (rounds < 1) rounds = 1;
    if (npump < 1 || npump > 6) npump = 2;
    if (nconn < 1 || nconn > 6) nconn = 2;

    pin_cpu(2);

    out_printf("trigger start rounds=%ld pump=%d conn=%d uid=%d\n", rounds, npump, nconn, (int)getuid());
    out_printf("phase=connect-race + inflight-pump + gc-close storm\n");
    out_printf("unix_socks_before=%d\n", count_unix());

    pthread_t pth[8];
    pthread_t cth[8];
    struct pump_ctx pctx[8];
    struct conn_ctx cctx[8];
    for (int i = 0; i < npump; i++) {
        pctx[i].stop = 0;
        pctx[i].sent = 0;
        pctx[i].eagain = 0;
        pctx[i].eperm = 0;
        pctx[i].other = 0;
        pthread_create(&pth[i], NULL, pump, &pctx[i]);
    }
    for (int i = 0; i < nconn; i++) {
        cctx[i].stop = 0;
        cctx[i].ok = 0;
        cctx[i].fail = 0;
        cctx[i].bind_fail = 0;
        pthread_create(&cth[i], NULL, conn_racer, &cctx[i]);
    }

    long gc_calls = 0;
    long fails = 0;
    for (long r = 0; r < rounds; r++) {
        int t[2];
        if (socketpair(AF_UNIX, SOCK_DGRAM, 0, t) == 0) {
            close(t[0]);
            close(t[1]);
            gc_calls++;
        } else {
            fails++;
        }
        if ((r + 1) % 2000 == 0) {
            long ok = 0, bad = 0;
            for (int i = 0; i < nconn; i++) {
                ok += cctx[i].ok;
                bad += cctx[i].fail;
            }
            out_printf("round=%ld gc_close=%ld pair_fail=%ld conn_ok=%ld conn_fail=%ld unix_socks=%d\n",
                       r + 1, gc_calls, fails, ok, bad, count_unix());
        }
    }

    for (int i = 0; i < npump; i++) pctx[i].stop = 1;
    for (int i = 0; i < nconn; i++) cctx[i].stop = 1;

    long total = 0, eagain = 0, eperm = 0, other = 0;
    for (int i = 0; i < npump; i++) {
        pthread_join(pth[i], NULL);
        total += pctx[i].sent;
        eagain += pctx[i].eagain;
        eperm += pctx[i].eperm;
        other += pctx[i].other;
    }
    long conn_ok = 0, conn_fail = 0, conn_bind_fail = 0;
    for (int i = 0; i < nconn; i++) {
        pthread_join(cth[i], NULL);
        conn_ok += cctx[i].ok;
        conn_fail += cctx[i].fail;
        conn_bind_fail += cctx[i].bind_fail;
    }

    out_printf("trigger done rounds=%ld gc_close=%ld pair_fail=%ld inflight_sent=%ld eagain=%ld eperm=%ld other=%ld\n",
               rounds, gc_calls, fails, total, eagain, eperm, other);
    out_printf("conn_ok=%ld conn_fail=%ld conn_bind_fail=%ld unix_socks_after=%d alive\n",
               conn_ok, conn_fail, conn_bind_fail, count_unix());
    return 0;
}
