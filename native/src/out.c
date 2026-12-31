#include "kit.h"

static char *g_buf = NULL;
static size_t g_len = 0;
static size_t g_cap = 0;
static int g_stdout = 1;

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
    if (g_stdout) {
        fwrite(tmp, 1, (size_t)n, stdout);
        fflush(stdout);
    } else {
        out_append(tmp, (size_t)n);
    }
}

const char *out_take(void) {
    return g_buf ? g_buf : "";
}
