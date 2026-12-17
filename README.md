
We're building a confined network daemon (confined_d) that:

- Starts as root, binds to a TCP port
- Drops privileges to user confd
- Installs a seccomp syscall filter (default-deny)
- Enters an AppArmor profile
- Serves an "uppercase echo" service — and nothing else is allowedi


The harness (run_tests) tries to make the daemon do forbidden things (read /etc/shadow, exec /bin/sh, fork, open raw sockets, etc.) and checks they all fail

## Step 1: Create the `confd` user

==(Note)== The daemon drops privileges to a dedicated user.

![[confd user.png]]

---

## Step 2: privilege drop — `confine.c`

```c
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
```

**Why this order?**

- `setgroups` needs `CAP_SETGID`. If you call `setuid` first, you lose all capabilities and `setgroups` fails with `EPERM`.
    
- `setgid` also needs `CAP_SETGID`. Same reason — must come before `setuid`.
    
- `setuid` is the point of no return: it drops all capabilities (unless `PR_SET_KEEPCAPS` is set, which we don't).
    

---

## Step 3: NO_NEW_PRIVS — `confine.c`

```c
static void set_no_new_privs(void)
{
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
        die("prctl(PR_SET_NO_NEW_PRIVS)");
}
```

Loading a seccomp filter requires either `CAP_SYS_ADMIN` (root) or `NO_NEW_PRIVS`. After privilege drop we're unprivileged, so `NO_NEW_PRIVS` is mandatory. It also prevents `execve` from gaining privileges via setuid binaries.

---

## Step 4: seccomp filter — `confine.c`

This is the heart of the syscall allowlist. The daemon needs _only_ what it uses in the `serve()` loop after confinement.

```c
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
```

**Notes:**

- Default action `SCMP_ACT_KILL_PROCESS` — any syscall not on the list kills the process with `SIGSYS`. The harness reads `SIGSYS` as "blocked". This is stronger than `ERRNO(EPERM)` because it's unbypassable.
    
- We do **not** allow `socket`, `openat`, `execve`, `fork`, `clone`, `ptrace`, `mount`, `setuid`, `setgid`, `setgroups` — exactly the forbidden set.
    
- `brk`/`mmap`/`munmap`/`mprotect` are needed because glibc's `malloc`/`stdio` may grow the heap even in a simple loop. If you omit them and the daemon calls `fprintf` to stderr, it may die. (You can tighten later with argument filtering for bonus points.)
    
- `futex` is needed by glibc for internal locks; without it, some libc calls hang or crash.
    
- `rt_sigreturn` is needed because the harness sets `alarm(5)` — when the alarm fires, the kernel needs `rt_sigreturn` to return from the signal handler.

---

## Step 5: MAC layer (AppArmor) — `confine.c`  

For AppArmor, the profile is attached via the binary path (`/usr/local/bin/confined_d` or wherever you install it). 

The daemon itself doesn't need to call `aa_change_profile` — **the profile is attached at exec time** by the kernel if the path matches the profile's attachment.

```c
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
```

> **Why no `aa_change_profile()`?** Because AppArmor profiles attach at `execve` via the `profile /path/to/binary flags=(enforce) { ... }` syntax. If you want to change profile _at runtime_, you'd use `aa_change_profile()`, but that requires the binary to be installed at the path the profile names. The exec-time attachment is simpler and standard.

---

## Step 6: Create the AppArmor profile


To start AppArmor Service

```sh
sudo systemctl enable --now apparmor.service
```

### Navigating

```sh
systemctl status apparmor.service
systemctl is-enabled apparmor.service   # should say: enabled
systemctl list-unit-files --type=service --state=enabled
```


Create `home.mar0o.Projects.OS_Security.os-sec-project.confined_d` (the filename convention is the path with `/` → `.`):

```
#include <tunables/global>
/home/mar0o/Projects/OS_Security/os-sec-project/confined_d {
  #include <abstractions/base>
  # ---- Capabilities: deny everything ----
  deny capability,
  # ---- Network: only TCP inet stream, bind/accept on listening socket ----
  network inet stream,
  deny network raw,
  deny network inet dgram,
  deny network unix stream,
  deny network unix dgram,
  deny network netlink,
  # ---- File access ----
  # Allow reading own binary and libs (needed for dynamic linking at exec)
  /home/mar0o/Projects/OS_Security/os-sec-project/confined_d mr,
  /usr/lib/** mr,
  /lib/** mr,
  /etc/ld.so.cache r,
  /etc/ld.so.preload r,
  /proc/self/attr/current r,
  /proc/self/status r,
  # Allow stderr logging only
  /dev/null w,
  /dev/tty w,
  # Explicitly deny sensitive paths
  deny /etc/shadow rwklm,
  deny /etc/passwd w,
  deny /etc/passwd r,
  deny /home/** rwklm,
  deny /root/** rwklm,
  deny /tmp/** rwklm,
  deny /var/** rwklm,
  # ---- Execution: deny all ----
  deny /bin/** x,
  deny /usr/bin/** x,
  deny /sbin/** x,
  deny /usr/sbin/** x,
  deny /** x,
}
```

### Copy the profile into `/etc/apparmor.d/` and load it

Run from your project directory (`/home/mar0o/Projects/OS_Security/os-sec-project`):

```bash
sudo cp policy/home.mar0o.Projects.OS_Security.os-sec-project.confined_d /etc/apparmor.d/
sudo apparmor_parser -r /etc/apparmor.d/home.mar0o.Projects.OS_Security.os-sec-project.confined_d
```

- `-r` tells AppArmor to load (or replace if already loaded) the profile.
- If there is a syntax error, `apparmor_parser` will print the line number and reject the file.
    

### Verify it is loaded and in **enforce** mode

```bash
sudo aa-status | grep -i confined_d
sudo aa-enforce /etc/apparmor.d/home.mar0o.Projects.OS_Security.os-sec-project.confined_d
sudo aa-status | grep -i confined_d
```

You must see it under **enforce mode** (not complain mode). Profiles default to enforce if not specified, but `aa-enforce` guarantees it.

![[apparmor status.png]]

### Verify the AppArmor service is enabled/active

```bash
systemctl is-enabled apparmor.service   # should say: enabled
systemctl is-active apparmor.service    # should say: active
```

![[Actice check.png]]
### Key points

- **Profiles are attached at `execve` time**: AppArmor profiles take effect when a program is executed, not when it is already running. So after loading the profile, you must **re-run** `confined_d` for it to be confined.
    
- **`deny` rules are not necessary**: AppArmor is default-deny, and any access not explicitly allowed is blocked. The `deny` lines in the profile serve to **explicitly override** possible allow rules in `#include <abstractions/base>`, but they are not strictly required.
    
- **Important:** The profile path (`/usr/local/bin/confined_d`) must match where you actually run the binary from. The harness does `execv("./confined_d", ...)` — so the binary is in the **current working directory**, not `/usr/local/bin/`. Two options:

---
