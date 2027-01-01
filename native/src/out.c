#include "kit.h"
#include <pthread.h>
#include <stdint.h>
#include <signal.h>
#include <sys/wait.h>

static char *g_buf = NULL;
static size_t g_len = 0;
static size_t g_cap = 0;
static int g_stdout = 1;
static void (*g_sink)(const char *, size_t) = NULL;

void out_init(int to_stdout) {
    g_stdout = to_stdout;
    out_reset();
}

void out_reset(void) {
    g_len = 0;
    if (g_buf) g_buf[0] = 0;
}

static int out_append(const char *s, size_t n) {
    if (g_len + n + 1 > g_cap) {
        size_t cap = g_cap ? g_cap : 4096;
        while (cap < g_len + n + 1) cap *= 2;
        char *p = realloc(g_buf, cap);
        if (!p) return -1;
        g_buf = p;
        g_cap = cap;
    }
    memcpy(g_buf + g_len, s, n);
    g_len += n;
    g_buf[g_len] = 0;
    return 0;
}

void out_printf(const char *fmt, ...) {
    char tmp[2048];
    char *big = NULL;
    char *out = tmp;
    size_t cap = sizeof(tmp);
    va_list ap;
    va_start(ap, fmt);
    va_list ap2;
    va_copy(ap2, ap);
    int n = vsnprintf(tmp, sizeof(tmp), fmt, ap);
    va_end(ap);
    if (n <= 0) { va_end(ap2); return; }
    if ((size_t)n >= cap) {
        big = malloc((size_t)n + 1);
        if (!big) { va_end(ap2); return; }
        vsnprintf(big, (size_t)n + 1, fmt, ap2);
        out = big;
        cap = (size_t)n + 1;
    }
    va_end(ap2);
    if (g_stdout == 1) {
        fwrite(out, 1, (size_t)n, stdout);
        fflush(stdout);
        if (big) free(big);
        return;
    }
    out_append(out, (size_t)n);
    if (big) free(big);
    if (g_stdout == 2 && g_sink && strchr(g_buf, '\n')) {
        g_sink(g_buf, g_len);
        g_len = 0;
        g_buf[0] = 0;
    }
}

void out_set_sink(void (*fn)(const char *, size_t)) {
    g_sink = fn;
}

void out_flush(void) {
    if (g_stdout == 2 && g_sink && g_len > 0) {
        g_sink(g_buf, g_len);
        g_len = 0;
        if (g_buf) g_buf[0] = 0;
    }
}

const char *out_take(void) {
    return g_buf ? g_buf : "";
}

int g_busy = 0;
volatile int g_abort = 0;
static volatile pid_t g_child = 0;

void out_abort_all(void) {
    g_abort = 1;
    exploit_stop();
    pid_t p = g_child;
    if (p > 0) kill(p, SIGKILL);
}

int out_child_alive(void) {
    return g_child > 0;
}

static long now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000L + ts.tv_nsec / 1000000L;
}

static void *reaper_main(void *arg) {
    pid_t p = (pid_t)(intptr_t)arg;
    for (int i = 0; i < 240; i++) {
        int st = 0;
        pid_t w = waitpid(p, &st, WNOHANG);
        if (w == p || (w < 0 && errno == ECHILD)) return NULL;
        usleep(500000);
    }
    return NULL;
}

static void reap_detached(pid_t p) {
    pthread_t t;
    if (pthread_create(&t, NULL, reaper_main, (void *)(intptr_t)p) == 0) pthread_detach(t);
}

void out_force_reset(void) {
    g_abort = 1;
    pid_t p = g_child;
    if (p > 0) {
        kill(p, SIGKILL);
        reap_detached(p);
    }
    g_child = 0;
    g_busy = 0;
}

static void drain_fd(int fd) {
    char buf[1024];
    for (;;) {
        ssize_t n = read(fd, buf, sizeof(buf) - 1);
        if (n <= 0) return;
        buf[n] = 0;
        out_printf("%s", buf);
    }
}

int out_run_isolated(int (*fn)(int, char **), int argc, char **argv, const char *tag) {
    if (__sync_lock_test_and_set(&g_busy, 1)) {
        return 0;
    }
    g_abort = 0;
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
        dup2(pfd[1], 1);
        close(pfd[1]);
        out_init(1);
        int r = fn(argc, argv);
        fflush(stdout);
        _exit(r);
    }
    g_child = pid;
    close(pfd[1]);
    fcntl(pfd[0], F_SETFL, fcntl(pfd[0], F_GETFL) | O_NONBLOCK);
    if (tag) out_printf("[%s] 隔离进程 pid=%d\n", tag, (int)pid);
    int status = 0;
    int reaped = 0;
    int killed = 0;
    long abort_ms = 0;
    while (!reaped) {
        drain_fd(pfd[0]);
        if (g_abort && !killed) {
            kill(pid, SIGKILL);
            killed = 1;
            abort_ms = now_ms();
        }
        if (killed && abort_ms && now_ms() - abort_ms > 8000) {
            out_printf("!!! 子进程卡在内核里杀不掉，已放弃等待，界面解锁（它不会再卡住按钮）\n");
            reap_detached(pid);
            g_child = 0;
            __sync_lock_release(&g_busy);
            return 0;
        }
        pid_t w = waitpid(pid, &status, WNOHANG);
        if (w == pid) {
            reaped = 1;
            break;
        }
        if (w < 0 && errno != EINTR) {
            reaped = 1;
            break;
        }
        usleep(20000);
    }
    drain_fd(pfd[0]);
    close(pfd[0]);
    g_child = 0;
    if (killed) {
        out_printf("已按停止中断，隔离进程已回收\n");
    } else if (WIFSIGNALED(status)) {
        out_printf("!!! 内核交互把隔离进程打崩了，信号 %d，位置在上面最后一行\n", WTERMSIG(status));
        out_printf("!!! 界面进程仍存活，这条就是崩溃点，不用重装\n");
    }
    __sync_lock_release(&g_busy);
    return 0;
}

void out_busy_release(void) {
    __sync_lock_release(&g_busy);
}

int out_busy(void) {
    return g_busy;
}
