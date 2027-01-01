#include "kit.h"
#include <sys/wait.h>
#include <unistd.h>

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
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(tmp, sizeof(tmp), fmt, ap);
    va_end(ap);
    if (n <= 0) return;
    if ((size_t)n >= sizeof(tmp)) n = (int)sizeof(tmp) - 1;
    if (g_stdout == 1) {
        fwrite(tmp, 1, (size_t)n, stdout);
        fflush(stdout);
        return;
    }
    out_append(tmp, (size_t)n);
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

int out_run_isolated(int (*fn)(int, char **), int argc, char **argv, const char *tag) {
    if (__sync_lock_test_and_set(&g_busy, 1)) {
        out_init(0);
        out_printf("上一次还在跑，等它结束或点停止\n");
        out_flush();
        __sync_lock_release(&g_busy);
        return 0;
    }
    int pfd[2];
    if (pipe(pfd) != 0) {
        __sync_lock_release(&g_busy);
        return 0;
    }
    fflush(stdout);
    pid_t pid = fork();
    if (pid < 0) {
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
    close(pfd[1]);
    if (tag) out_printf("[%s] 隔离进程 pid=%d\n", tag, (int)pid);
    char buf[4096];
    for (;;) {
        ssize_t n = read(pfd[0], buf, sizeof(buf) - 1);
        if (n <= 0) break;
        buf[n] = 0;
        out_printf("%s", buf);
    }
    close(pfd[0]);
    int status = 0;
    waitpid(pid, &status, 0);
    if (WIFSIGNALED(status)) {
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
