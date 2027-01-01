#ifndef KIT_H
#define KIT_H

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <stdio.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <sched.h>
#include <dirent.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <pthread.h>

void out_init(int to_stdout);
void out_printf(const char *fmt, ...);
void out_reset(void);
const char *out_take(void);
void out_set_sink(void (*fn)(const char *, size_t));
void out_flush(void);
void exploit_stop(void);

int cmd_probe(int argc, char **argv);
int cmd_trigger(int argc, char **argv);
int cmd_scan(int argc, char **argv);
int cmd_matrix(int argc, char **argv);
int cmd_binder(int argc, char **argv);
int cmd_kgsl(int argc, char **argv);
int cmd_exploit(int argc, char **argv);
int cmd_audit(int argc, char **argv);
int cmd_try(int argc, char **argv);
int cmd_gc(int argc, char **argv);
int out_run_isolated(int (*fn)(int, char **), int argc, char **argv, const char *tag);
void out_busy_release(void);
int out_busy(void);
void out_abort_all(void);
void out_force_reset(void);
int out_child_alive(void);
extern volatile int g_abort;
void env_line(char *dst, size_t n);

#endif
