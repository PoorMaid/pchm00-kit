#include "kit.h"

static void usage(const char *p) {
    fprintf(stderr, "usage: %s <probe|trigger> [args]\n", p);
    fprintf(stderr, "  probe                    dump runtime capability facts\n");
    fprintf(stderr, "  trigger [rounds] [thr]   attempt unix gc race\n");
}

int main(int argc, char **argv) {
    out_init(1);
    if (argc < 2) {
        usage(argv[0]);
        return 2;
    }
    if (!strcmp(argv[1], "probe")) {
        return cmd_probe(argc - 1, argv + 1);
    }
    if (!strcmp(argv[1], "trigger")) {
        return cmd_trigger(argc - 1, argv + 1);
    }
    usage(argv[0]);
    return 2;
}
