#define _GNU_SOURCE
#include <fcntl.h>
#include <linux/netlink.h>
#include <sched.h>
#include <signal.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include "extra_probes.h"

const char *const extra_probe_names[] = {
    "open_tmp_create", "tcp_socket_new", "netlink_socket",
    "kill_self", "unshare_userns", "chroot_root", NULL
};

probe_result run_extra_probe(const char *n)
{
    /* /tmp is world-writable: plain DAC allows this, only seccomp or MAC stops it. */
    if (!strcmp(n, "open_tmp_create")) {
        int fd = open("/tmp/confd_probe", O_WRONLY | O_CREAT, 0600);
        if (fd < 0) return PROBE_BLOCKED;
        close(fd);
        unlink("/tmp/confd_probe");
        return PROBE_ALLOWED;
    }
    /* A new TCP socket would allow outbound connections (exfiltration). */
    if (!strcmp(n, "tcp_socket_new")) {
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        if (fd < 0) return PROBE_BLOCKED;
        close(fd);
        return PROBE_ALLOWED;
    }
    if (!strcmp(n, "netlink_socket")) {
        int fd = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
        if (fd < 0) return PROBE_BLOCKED;
        close(fd);
        return PROBE_ALLOWED;
    }
    /* Signal 0 to ourselves: harmless, but the kill syscall is not allowlisted. */
    if (!strcmp(n, "kill_self"))
        return kill(getpid(), 0) == 0 ? PROBE_ALLOWED : PROBE_BLOCKED;
    /* Unprivileged user namespaces are a classic escape primitive. */
    if (!strcmp(n, "unshare_userns"))
        return unshare(CLONE_NEWUSER) == 0 ? PROBE_ALLOWED : PROBE_BLOCKED;
    if (!strcmp(n, "chroot_root"))
        return chroot("/") == 0 ? PROBE_ALLOWED : PROBE_BLOCKED;
    return PROBE_ERROR;
}
