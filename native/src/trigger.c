#include "kit.h"
#include <sched.h>
#include <sys/resource.h>

struct pump_ctx {
    volatile int stop;
    volatile long sent;
    volatile long eagain;
    volatile long eperm;
    volatile long other;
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

int cmd_trigger(int argc, char **argv) {
    long rounds = argc > 1 ? atol(argv[1]) : 20000;
    int nthreads = argc > 2 ? atoi(argv[2]) : 3;
    if (rounds < 1) rounds = 1;
    if (nthreads < 1 || nthreads > 8) nthreads = 3;

    pin_cpu(2);
    setpriority(PRIO_PROCESS, 0, -19);

    out_printf("trigger start rounds=%ld threads=%d uid=%d\n", rounds, nthreads, (int)getuid());
    out_printf("phase=inflight-pump + gc-close storm\n");

    pthread_t th[8];
    struct pump_ctx ctx[8];
    for (int i = 0; i < nthreads; i++) {
        ctx[i].stop = 0;
        ctx[i].sent = 0;
        ctx[i].eagain = 0;
        ctx[i].eperm = 0;
        ctx[i].other = 0;
        pthread_create(&th[i], NULL, pump, &ctx[i]);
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
            out_printf("round=%ld gc_close=%ld pair_fail=%ld\n", r + 1, gc_calls, fails);
        }
    }

    for (int i = 0; i < nthreads; i++) ctx[i].stop = 1;
    long total = 0, eagain = 0, eperm = 0, other = 0;
    for (int i = 0; i < nthreads; i++) {
        pthread_join(th[i], NULL);
        total += ctx[i].sent;
        eagain += ctx[i].eagain;
        eperm += ctx[i].eperm;
        other += ctx[i].other;
    }

    out_printf("trigger done rounds=%ld gc_close=%ld pair_fail=%ld inflight_sent=%ld eagain=%ld eperm=%ld other=%ld alive\n",
               rounds, gc_calls, fails, total, eagain, eperm, other);
    return 0;
}
