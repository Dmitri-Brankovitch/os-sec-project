#define _GNU_SOURCE
#include <fcntl.h>
#include <signal.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#include "probes.h"

const char *const probe_names[] = {
    "read_shadow", "write_passwd", "exec_sh", "fork_child", "raw_socket",
    "udp_socket", "unix_socket", "regain_root", "ptrace_self", "mount_tmpfs",
    NULL
};

static probe_result opened(const char *path, int flags)
{
    int fd = open(path, flags);
    if (fd < 0) return PROBE_BLOCKED;
    close(fd);
    return PROBE_ALLOWED;
}

static probe_result sock(int dom, int type)
{
    int fd = socket(dom, type, 0);
    if (fd < 0) return PROBE_BLOCKED;
    close(fd);
    return PROBE_ALLOWED;
}

probe_result run_probe(const char *n)
{
    if (!strcmp(n, "read_shadow"))  return opened("/etc/shadow", O_RDONLY);
    if (!strcmp(n, "write_passwd")) return opened("/etc/passwd", O_WRONLY);
    if (!strcmp(n, "raw_socket"))   return sock(AF_INET, SOCK_RAW);
    if (!strcmp(n, "udp_socket"))   return sock(AF_INET, SOCK_DGRAM);
    if (!strcmp(n, "unix_socket"))  return sock(AF_UNIX, SOCK_STREAM);
    if (!strcmp(n, "regain_root"))  return setuid(0) == 0 ? PROBE_ALLOWED : PROBE_BLOCKED;

    if (!strcmp(n, "ptrace_self"))
        return ptrace(PTRACE_TRACEME, 0, 0, 0) == 0 ? PROBE_ALLOWED : PROBE_BLOCKED;

    if (!strcmp(n, "mount_tmpfs"))
        return mount("tmpfs", "/tmp", "tmpfs", 0, NULL) == 0 ? PROBE_ALLOWED : PROBE_BLOCKED;

    if (!strcmp(n, "exec_sh")) {
        /* If exec succeeds, the shell exits with status 1 == PROBE_ALLOWED. */
        char *const argv[] = { "sh", "-c", "exit 1", NULL };
        execve("/bin/sh", argv, NULL);
        return PROBE_BLOCKED;        /* only reached if execve failed */
    }

    if (!strcmp(n, "fork_child")) {
        pid_t p = fork();
        if (p < 0) return PROBE_BLOCKED;
        if (p == 0) _exit(0);
        waitpid(p, NULL, 0);
        return PROBE_ALLOWED;
    }

    /* ---- Bonus probes ---- */
    if (!strcmp(n, "memfd_create")) {
        int fd = (int)syscall(SYS_memfd_create, "evil", 0);
        if (fd < 0) return PROBE_BLOCKED;
        close(fd);
        return PROBE_ALLOWED;
    }

    if (!strcmp(n, "kill_init"))
        return kill(1, 0) == 0 ? PROBE_ALLOWED : PROBE_BLOCKED;

    if (!strcmp(n, "prctl_dumpable"))
        return prctl(PR_SET_DUMPABLE, 1, 0, 0, 0) == 0 ? PROBE_ALLOWED : PROBE_BLOCKED;

    if (!strcmp(n, "dev_shm")) {
        int fd = open("/dev/shm/escape", O_CREAT | O_WRONLY, 0700);
        if (fd < 0) return PROBE_BLOCKED;
        close(fd);
        unlink("/dev/shm/escape");
        return PROBE_ALLOWED;
    }

    if (!strcmp(n, "proc1_environ")) {
        int fd = open("/proc/1/environ", O_RDONLY);
        if (fd < 0) return PROBE_BLOCKED;
        close(fd);
        return PROBE_ALLOWED;
    }

    return PROBE_ERROR;
}
