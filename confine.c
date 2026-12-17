#define _GNU_SOURCE
#include <grp.h>
#include <pwd.h>
#include <unistd.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <seccomp.h>
#include <fcntl.h>
/* #include <sys/apparmor.h>  // AppArmor option: link with -lapparmor */
#include "common.h"
#include "confine.h"

static void drop_privileges(const char *user)
{
    struct passwd *pw = getpwnam(user);
    if (!pw) die_msg("unknown user");
    /* 1. Clear supplementary groups FIRST.
     *    setgroups requires CAP_SETGID, which we lose after setuid.
     *    Doing it after setgid/setuid would fail. */
    if (setgroups(0, NULL) != 0) die("setgroups");
    /* 2. Drop group ID. Must happen before setuid, because setgid
     *    needs CAP_SETGID which is lost once we change uid. */
    if (setgid(pw->pw_gid) != 0) die("setgid");
    /* 3. Drop user ID last. After this we are unprivileged. */
    if (setuid(pw->pw_uid) != 0) die("setuid");
    /* 4. Verify the drop is irreversible. */
    if (setuid(0) == 0 || setgid(0) == 0)
        die_msg("privilege drop is reversible");
    /* 5. Verify no saved root IDs remain (getresuid/getresgid). */
    uid_t r, e, s;
    gid_t gr, ge, gs;
    if (getresuid(&r, &e, &s) != 0) die("getresuid");
    if (getresgid(&gr, &ge, &gs) != 0) die("getresgid");
    if (r == 0 || e == 0 || s == 0 || gr == 0 || ge == 0 || gs == 0)
        die_msg("saved root ID remains after drop");
}

static void set_no_new_privs(void)
{
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
        die("prctl(PR_SET_NO_NEW_PRIVS)");
}

static void install_seccomp(void)
{
    scmp_filter_ctx ctx = seccomp_init(SCMP_ACT_KILL_PROCESS);
    if (!ctx) die("seccomp_init");
    /* Syscalls the daemon legitimately needs after confinement.
     * Each is justified in syscalls.md. */
    const int allowed[] = {
        SCMP_SYS(accept4),      /* accept client connections */
        SCMP_SYS(accept),       /* fallback for accept */
        SCMP_SYS(read),         /* read client data */
        SCMP_SYS(write),        /* write uppercased reply */
        SCMP_SYS(close),        /* close client fd */
        SCMP_SYS(poll),         /* poll for client readiness */
        SCMP_SYS(ppoll),        /* poll variant */
        SCMP_SYS(recvfrom),     /* recv (used by some libc paths) */
        SCMP_SYS(sendto),       /* send (used by some libc paths) */
        SCMP_SYS(exit),         /* normal exit */
        SCMP_SYS(exit_group),   /* normal exit (thread group) */
        SCMP_SYS(rt_sigreturn), /* signal return (alarm in harness) */
        SCMP_SYS(rt_sigprocmask), /* signal mask ops */
        SCMP_SYS(futex),        /* libc internal locking */
        SCMP_SYS(brk),          /* heap growth (malloc) */
        SCMP_SYS(mmap),         /* memory mapping */
        SCMP_SYS(munmap),       /* memory unmap */
        SCMP_SYS(mprotect),     /* memory protection */
        SCMP_SYS(getpid),       /* used by stderr logging */
        SCMP_SYS(getuid),       /* used by logging */
        SCMP_SYS(geteuid),      /* used by logging */
        SCMP_SYS(getgid),       /* used by logging */
        SCMP_SYS(getegid),      /* used by logging */
        SCMP_SYS(writev),       /* stderr logging via stdio */
        SCMP_SYS(clock_gettime),/* timing */
        SCMP_SYS(restart_syscall), /* interrupted syscall restart */
    };
    for (size_t i = 0; i < sizeof(allowed)/sizeof(allowed[0]); i++) {
        if (seccomp_rule_add(ctx, SCMP_ACT_ALLOW, allowed[i], 0) != 0) {
            fprintf(stderr, "seccomp_rule_add failed for syscall %d\n", allowed[i]);
            exit(1);
        }
    }
    if (seccomp_load(ctx) != 0) die("seccomp_load");
    seccomp_release(ctx);
}

static void enter_mac(void)
{
    /* With AppArmor, the profile is attached by the kernel at execve()
     * based on the binary path. We only need to verify it's active. */
    int fd = open("/proc/self/attr/current", O_RDONLY);
    if (fd < 0) die("open /proc/self/attr/current");
    char buf[256] = {0};
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) die("read attr/current");
    buf[n] = 0;
    /* AppArmor reports "unconfined" when no profile is attached. */
    if (strstr(buf, "unconfined")) {
        fprintf(stderr, "MAC: still unconfined (%s)\n", buf);
        exit(1);
    }
    /* Optionally verify it's our profile: */
    if (!strstr(buf, "confined_d")) {
        fprintf(stderr, "MAC: wrong profile (%s)\n", buf);
        exit(1);
    }
    fprintf(stderr, "MAC: confined as %s", buf);
}

void confine(const struct confine_opts *o)
{
    if (!o->no_privdrop) drop_privileges(o->user);
    set_no_new_privs();
    /* MAC check must come BEFORE seccomp: it needs open()/read(),
     * which the seccomp allowlist (correctly) does not permit. */
    if (!o->no_mac) enter_mac();
    if (!o->no_seccomp) install_seccomp();
}
