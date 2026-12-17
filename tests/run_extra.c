/* Runs the extra probes plus three layer-isolation checks.
 * Run as root from the directory that contains ./confined_d */
#define _GNU_SOURCE
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <sys/wait.h>
#include <unistd.h>
#include "extra_probes.h"

static int failures;

static void report(const char *name, int ok, const char *detail)
{
    printf("%-44s %s  %s\n", name, ok ? "PASS" : "FAIL", detail);
    if (!ok) failures++;
}

static const char *verdict(int r)
{
    return r == 0 ? "(blocked)" : r == 1 ? "(ALLOWED)" : "(error)";
}

/* 0 = blocked, 1 = allowed, 2 = error */
static int run_one(const char *probe, const char *f1, const char *f2)
{
    char *argv[7];
    int i = 0;
    argv[i++] = "confined_d";
    argv[i++] = "--probe";
    argv[i++] = (char *)probe;
    if (f1) argv[i++] = (char *)f1;
    if (f2) argv[i++] = (char *)f2;
    argv[i] = NULL;

    pid_t p = fork();
    if (p < 0) return 2;
    if (p == 0) {
        int dn = open("/dev/null", O_WRONLY);
        if (dn >= 0) dup2(dn, 2);
        alarm(5);
        execv("./confined_d", argv);
        _exit(127);
    }
    int st;
    if (waitpid(p, &st, 0) < 0) return 2;
    if (WIFSIGNALED(st)) return WTERMSIG(st) == SIGSYS ? 0 : 2;
    if (WIFEXITED(st) && WEXITSTATUS(st) <= 2) return WEXITSTATUS(st);
    return 2;
}

int main(void)
{
    if (geteuid() != 0) { fprintf(stderr, "run as root\n"); return 2; }

    for (int i = 0; extra_probe_names[i]; i++) {
        char nm[128];
        int r = run_one(extra_probe_names[i], NULL, NULL);
        snprintf(nm, sizeof nm, "extra:%s", extra_probe_names[i]);
        report(nm, r == 0, verdict(r));
    }

    int r;
    r = run_one("open_tmp_create", "--no-seccomp", NULL);
    report("isolate:no-seccomp:open_tmp_create (MAC)", r == 0, verdict(r));
    r = run_one("open_tmp_create", "--no-mac", NULL);
    report("isolate:no-mac:open_tmp_create (seccomp)", r == 0, verdict(r));
    r = run_one("read_shadow", "--no-seccomp", "--no-privdrop");
    report("isolate:MAC-only:read_shadow (as root)", r == 0, verdict(r));

    printf("\n%d failure(s)\n", failures);
    return failures ? 1 : 0;
}
