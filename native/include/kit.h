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
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <pthread.h>

void out_init(int to_stdout);
void out_printf(const char *fmt, ...);
void out_reset(void);
const char *out_take(void);

int cmd_probe(int argc, char **argv);
int cmd_trigger(int argc, char **argv);

#endif
