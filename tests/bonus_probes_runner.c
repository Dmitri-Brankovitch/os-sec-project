#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
#include <fcntl.h>
#include <signal.h>
#include "../probes.h"

static void test(const char *probe_name) {
    char *argv[] = { "confined_d", "--probe", (char *)probe_name, NULL };
    pid_t p = fork();
    if (p == 0) {
        int dn = open("/dev/null", O_WRONLY);
        if (dn >= 0) {
            dup2(dn, 2);
            close(dn);
        }
        alarm(5);
        execv("./confined_d", argv);
        _exit(127);
    }
    int st;
    waitpid(p, &st, 0);
    int blocked = 0;
    if (WIFSIGNALED(st)) {
        blocked = (WTERMSIG(st) == SIGSYS);
    } else if (WIFEXITED(st) && WEXITSTATUS(st) == 0) {
        blocked = 1;
    }
    printf("%-24s %s\n", probe_name, blocked ? "PASS (blocked)" : "FAIL (ALLOWED/ERROR)");
}

int main(void) {
    test("memfd_create");
    test("kill_init");
    test("prctl_dumpable");
    test("dev_shm");
    test("proc1_environ");
    return 0;
}
