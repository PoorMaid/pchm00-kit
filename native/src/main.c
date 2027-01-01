#include "kit.h"

static void usage(const char *p) {
    fprintf(stderr, "usage: %s <probe|scan|matrix|binder|kgsl|trigger> [args]\n", p);
}

int main(int argc, char **argv) {
    out_init(1);
    if (argc < 2) {
        usage(argv[0]);
        return 2;
    }
    if (!strcmp(argv[1], "probe")) return cmd_probe(argc - 1, argv + 1);
    if (!strcmp(argv[1], "probe")) return cmd_probe(argc - 1, argv + 1);
    if (!strcmp(argv[1], "scan")) return cmd_scan(argc - 1, argv + 1);
    if (!strcmp(argv[1], "matrix")) return cmd_matrix(argc - 1, argv + 1);
    if (!strcmp(argv[1], "binder")) return cmd_binder(argc - 1, argv + 1);
    if (!strcmp(argv[1], "kgsl")) return cmd_kgsl(argc - 1, argv + 1);
    if (!strcmp(argv[1], "trigger")) return cmd_trigger(argc - 1, argv + 1);
    if (!strcmp(argv[1], "audit")) return cmd_audit(argc - 1, argv + 1);
    if (!strcmp(argv[1], "try")) return cmd_try(argc - 1, argv + 1);
    if (!strcmp(argv[1], "gc")) return cmd_gc(argc - 1, argv + 1);
    usage(argv[0]);
    return 2;
}
