
We're building a confined network daemon (`confined_d`) that:

- Starts as root, binds to a TCP port
- Drops privileges to user `confd`
- Installs a seccomp syscall filter (default-deny)
- Enters an AppArmor profile
- Serves an "uppercase echo" service — and **nothing else is allowed**

The harness (`run_tests`) tries to make the daemon do forbidden things (read `/etc/shadow`, exec `/bin/sh`, fork, open raw sockets, etc.) and checks they all fail.

---

## Step 1: Create the `confd` user

> **Note:** The daemon drops privileges to a dedicated user.

```sh
sudo useradd -r -s /usr/sbin/nologin -M confd
```

Verify:

```sh
id confd
```

---

## Step 2: Privilege drop — `confine.c`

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

## Step 3: `NO_NEW_PRIVS` — `confine.c`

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
        SCMP_SYS(accept4),        /* accept client connections */
        SCMP_SYS(accept),         /* fallback for accept */
        SCMP_SYS(read),           /* read client data */
        SCMP_SYS(write),          /* write uppercased reply */
        SCMP_SYS(close),          /* close client fd */
        SCMP_SYS(poll),           /* poll for client readiness */
        SCMP_SYS(ppoll),          /* poll variant */
        SCMP_SYS(recvfrom),       /* recv (used by some libc paths) */
        SCMP_SYS(sendto),         /* send (used by some libc paths) */
        SCMP_SYS(exit),           /* normal exit */
        SCMP_SYS(exit_group),     /* normal exit (thread group) */
        SCMP_SYS(rt_sigreturn),   /* signal return (alarm in harness) */
        SCMP_SYS(rt_sigprocmask), /* signal mask ops */
        SCMP_SYS(futex),          /* libc internal locking */
        SCMP_SYS(brk),            /* heap growth (malloc) */
        SCMP_SYS(mmap),           /* memory mapping */
        SCMP_SYS(munmap),         /* memory unmap */
        SCMP_SYS(mprotect),       /* memory protection */
        SCMP_SYS(getpid),         /* used by stderr logging */
        SCMP_SYS(getuid),         /* used by logging */
        SCMP_SYS(geteuid),        /* used by logging */
        SCMP_SYS(getgid),         /* used by logging */
        SCMP_SYS(getegid),        /* used by logging */
        SCMP_SYS(writev),         /* stderr logging via stdio */
        SCMP_SYS(clock_gettime),  /* timing */
        SCMP_SYS(restart_syscall),/* interrupted syscall restart */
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

For AppArmor, the profile is attached via the binary path (`/home/mar0o/Projects/OS_Security/os-sec-project/confined_d` or wherever you install it).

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

### Start the AppArmor service

```sh
sudo systemctl enable --now apparmor.service
```

### Navigating

```sh
systemctl status apparmor.service
systemctl is-enabled apparmor.service   # should say: enabled
systemctl list-unit-files --type=service --state=enabled
```

### Create `home.mar0o.Projects.OS_Security.os-sec-project.confined_d`

(The filename convention is the path with `/` → `.`)

```apparmor
#include <tunables/global>

/home/mar0o/Projects/OS_Security/os-sec-project/confined_d {
  #include <abstractions/base>

  # Only the two caps needed for setgroups/setgid/setuid at startup.
  # NOTE: a blanket "deny capability," would override these (deny wins),
  # so we deny the dangerous ones explicitly instead. Any capability not
  # listed is denied by default in enforce mode.
  capability setgid,
  capability setuid,
  deny capability sys_admin,
  deny capability sys_ptrace,
  deny capability net_raw,
  deny capability net_admin,
  deny capability net_bind_service,
  deny capability dac_override,
  deny capability dac_read_search,
  deny capability sys_chroot,
  deny capability sys_module,
  deny capability chown,
  deny capability fowner,
  deny capability kill,

  # ---- Network: only TCP inet stream ----
  network inet stream,
  deny network raw,
  deny network inet dgram,
  deny network unix stream,
  deny network unix dgram,
  deny network netlink,

  # ---- File access ----
  /home/mar0o/Projects/OS_Security/os-sec-project/confined_d mr,
  /usr/lib/** mr,
  /usr/lib64/** mr,
  /lib/** mr,
  /lib64/** mr,
  /etc/ld.so.cache r,
  /etc/ld.so.preload r,
  /etc/ld.so.conf r,
  /etc/ld.so.conf.d/** r,
  /etc/passwd r,
  /etc/group r,
  /etc/nsswitch.conf r,
  /proc/*/attr/current r,
  /proc/*/status r,

  # stderr logging only
  /dev/null w,
  /dev/tty w,

  # Explicit denials
  deny /etc/shadow rwklm,
  deny /etc/passwd w,
  deny /root/** rwklm,
  deny /tmp/** rwklm,
  deny /var/** rwklm,
  deny /home/mar0o/.ssh/** rwklm,
  deny /home/mar0o/.gnupg/** rwklm,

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
sudo apparmor_parser -r -W policy/home.mar0o.Projects.OS_Security.os-sec-project.confined_d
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

### Verify the AppArmor service is enabled/active

```bash
systemctl is-enabled apparmor.service   # should say: enabled
systemctl is-active apparmor.service    # should say: active
```

### Key points

- **Profiles are attached at `execve` time**: AppArmor profiles take effect when a program is executed, not when it is already running. So after loading the profile, you must **re-run** `confined_d` for it to be confined.

- **`deny` rules are not necessary**: AppArmor is default-deny, and any access not explicitly allowed is blocked. The `deny` lines in the profile serve to **explicitly override** possible allow rules in `#include <abstractions/base>`, but they are not strictly required.

- **Important:** The profile path (`/home/mar0o/Projects/OS_Security/os-sec-project/confined_d`) must match where you actually run the binary from. The harness does `execv("./confined_d", ...)` — so the binary is in the **current working directory**, not `/usr/local/bin/`. Two options:
	  1. Install the binary to the profile path, or
	  2. Make the profile path match the actual binary location.

---

## Step 7: Fix the order in `confine()` in `confine.c`

```c
void confine(const struct confine_opts *o)
{
    if (!o->no_privdrop) drop_privileges(o->user);
    set_no_new_privs();
    /* MAC check must come BEFORE seccomp: it needs open()/read(),
     * which the seccomp allowlist (correctly) does not permit. */
    if (!o->no_mac) enter_mac();
    if (!o->no_seccomp) install_seccomp();
}
```

AppArmor is already attached by the kernel at `execve`, so checking it before seccomp loses nothing.

---

## Step 8: The serve loop — `confined.c`

```c
static void serve(int lfd)
{
    for (;;) {
        int cfd = accept(lfd, NULL, NULL);
        if (cfd < 0) {
            if (errno == EINTR) continue;
            die("accept");
        }
        /* Read lines, uppercase, reply. Buffer per connection. */
        char buf[1025];
        size_t used = 0;
        for (;;) {
            /* Read more data */
            ssize_t n = read(cfd, buf + used, sizeof(buf) - 1 - used);
            if (n < 0) {
                if (errno == EINTR) continue;
                break;  /* client error, close */
            }
            if (n == 0) break;  /* EOF */
            used += (size_t)n;
            /* Process complete lines */
            char *nl;
            while ((nl = memchr(buf, '\n', used)) != NULL) {
                size_t linelen = (size_t)(nl - buf) + 1;
                if (linelen > 1025) break;  /* over 1024 bytes -> close */
                /* Uppercase in place (including newline: no-op) */
                for (size_t i = 0; i < linelen; i++)
                    buf[i] = (char)toupper((unsigned char)buf[i]);
                /* Write reply */
                ssize_t w = write(cfd, buf, linelen);
                if (w < 0) { /* handle partial? for simplicity, ignore */ }
                /* Shift remaining data */
                size_t remain = used - linelen;
                memmove(buf, buf + linelen, remain);
                used = remain;
            }
            /* Line over 1024 bytes without newline -> close */
            if (used >= 1024 && memchr(buf, '\n', used) == NULL) {
                break;
            }
        }
        close(cfd);
    }
}
```

**Notes:**

- Sequential accept loop (no fork/threads) — matches spec.
- `read`/`write`/`accept`/`close` are all in the seccomp allowlist.
- Lines >1024 bytes close the client.
- No `fopen`/`open` after confinement — only stderr logging.


```sh
sudo strace -f ./confined_d --probe exec_sh


execve("./confined_d", ["./confined_d", "--probe", "exec_sh"], 0x7fff84cf5c58 /* 18 vars */) = 0
newfstatat(AT_FDCWD, "/etc/ld.so.cache", {st_mode=S_IFREG|0644, st_size=147063, ...}, 0) = 0
openat(AT_FDCWD, "/etc/ld.so.cache", O_RDONLY|O_CLOEXEC) = 3
fstat(3, {st_mode=S_IFREG|0644, st_size=147063, ...}) = 0
mmap(NULL, 147063, PROT_READ, MAP_PRIVATE, 3, 0) = 0x7fe73861c000
close(3)                                = 0
brk(NULL)                               = 0x560458488000
mmap(NULL, 8192, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0) = 0x7fe738692000
access("/etc/ld.so.preload", R_OK)      = -1 ENOENT (No such file or directory)
newfstatat(AT_FDCWD, "/etc/ld.so.cache", {st_mode=S_IFREG|0644, st_size=147063, ...}, 0) = 0
openat(AT_FDCWD, "/usr/lib/libseccomp.so.2", O_RDONLY|O_CLOEXEC) = 3
read(3, "\177ELF\2\1\1\0\0\0\0\0\0\0\0\0\3\0>\0\1\0\0\0\0\0\0\0\0\0\0\0"..., 1024) = 1024
fstat(3, {st_mode=S_IFREG|0755, st_size=178192, ...}) = 0
mmap(NULL, 180320, PROT_READ, MAP_PRIVATE|MAP_DENYWRITE, 3, 0) = 0x7fe7385ec000
mmap(0x7fe7385ee000, 61440, PROT_READ|PROT_EXEC, MAP_PRIVATE|MAP_FIXED|MAP_DENYWRITE, 3, 0x2000) = 0x7fe7385ee000
mmap(0x7fe7385fd000, 106496, PROT_READ, MAP_PRIVATE|MAP_FIXED|MAP_DENYWRITE, 3, 0x11000) = 0x7fe7385fd000
mmap(0x7fe738617000, 8192, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_FIXED|MAP_DENYWRITE, 3, 0x2a000) = 0x7fe738617000
close(3)                                = 0
newfstatat(AT_FDCWD, "/etc/ld.so.cache", {st_mode=S_IFREG|0644, st_size=147063, ...}, 0) = 0
openat(AT_FDCWD, "/usr/lib/libc.so.6", O_RDONLY|O_CLOEXEC) = 3
read(3, "\177ELF\2\1\1\3\0\0\0\0\0\0\0\0\3\0>\0\1\0\0\0\300y\2\0\0\0\0\0"..., 1024) = 1024
fstat(3, {st_mode=S_IFREG|0755, st_size=2215072, ...}) = 0
mmap(NULL, 2239312, PROT_READ, MAP_PRIVATE|MAP_DENYWRITE, 3, 0) = 0x7fe738200000
mmap(0x7fe738224000, 1552384, PROT_READ|PROT_EXEC, MAP_PRIVATE|MAP_FIXED|MAP_DENYWRITE, 3, 0x24000) = 0x7fe738224000
mmap(0x7fe73839f000, 483328, PROT_READ, MAP_PRIVATE|MAP_FIXED|MAP_DENYWRITE, 3, 0x19f000) = 0x7fe73839f000
mmap(0x7fe738415000, 24576, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_FIXED|MAP_DENYWRITE, 3, 0x214000) = 0x7fe738415000
mmap(0x7fe73841b000, 31568, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_FIXED|MAP_ANONYMOUS, -1, 0) = 0x7fe73841b000
close(3)                                = 0
mmap(NULL, 12288, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0) = 0x7fe73868f000
arch_prctl(ARCH_SET_FS, 0x7fe73868f740) = 0
set_tid_address(0x7fe73868fd68)         = 12257
set_robust_list(0x7fe73868fa20, 24)     = 0
rseq({cpu_id_start=0, cpu_id=RSEQ_CPU_ID_UNINITIALIZED, rseq_cs=NULL, flags=0, node_id=0, mm_cid=0, slice_ctrl={request=0, granted=0, __reserved=0}, __reserved=0}, 33, 0, 0x53053053) = 0
getrandom("\x67\x0f\xdc\xe3\xc0\x79\x63\x10\x65\x63\x2a\x53\xdd\x7f\x71\xca", 16, GRND_NONBLOCK) = 16
mprotect(0x7fe738415000, 16384, PROT_READ) = 0
mprotect(0x7fe738617000, 4096, PROT_READ) = 0
mprotect(0x560447492000, 4096, PROT_READ) = 0
mprotect(0x7fe738689000, 8192, PROT_READ) = 0
prlimit64(0, RLIMIT_STACK, NULL, {rlim_cur=8192*1024, rlim_max=RLIM64_INFINITY}) = 0
getrandom("\xbe\xf7\x6e\xe4\x7c\x1f\x73\x5b", 8, GRND_NONBLOCK) = 8
socket(AF_INET, SOCK_STREAM, IPPROTO_IP) = 3
setsockopt(3, SOL_SOCKET, SO_REUSEADDR, [1], 4) = 0
bind(3, {sa_family=AF_INET, sin_port=htons(9000), sin_addr=inet_addr("127.0.0.1")}, 16) = 0
listen(3, 8)                            = 0
brk(NULL)                               = 0x560458488000
brk(0x5604584a9000)                     = 0x5604584a9000
newfstatat(AT_FDCWD, "/etc/nsswitch.conf", {st_mode=S_IFREG|0644, st_size=359, ...}, 0) = 0
newfstatat(AT_FDCWD, "/", {st_mode=S_IFDIR|0555, st_size=4096, ...}, 0) = 0
openat(AT_FDCWD, "/etc/nsswitch.conf", O_RDONLY|O_CLOEXEC) = 4
fstat(4, {st_mode=S_IFREG|0644, st_size=359, ...}) = 0
read(4, "# Name Service Switch configurat"..., 4096) = 359
read(4, "", 4096)                       = 0
fstat(4, {st_mode=S_IFREG|0644, st_size=359, ...}) = 0
close(4)                                = 0
openat(AT_FDCWD, "/etc/passwd", O_RDONLY|O_CLOEXEC) = 4
fstat(4, {st_mode=S_IFREG|0644, st_size=2419, ...}) = 0
lseek(4, 0, SEEK_SET)                   = 0
read(4, "root:x:0:0::/root:/usr/bin/bash\n"..., 4096) = 2419
close(4)                                = 0
setgroups(0, NULL)                      = 0
setgid(945)                             = 0
setuid(945)                             = 0
setuid(0)                               = -1 EPERM (Operation not permitted)
setgid(0)                               = -1 EPERM (Operation not permitted)
getresuid([945], [945], [945])          = 0
getresgid([945], [945], [945])          = 0
prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)  = 0
openat(AT_FDCWD, "/proc/self/attr/current", O_RDONLY) = 4
read(4, "/home/mar0o/Projects/OS_Security"..., 255) = 69
close(4)                                = 0
write(2, "MAC: confined as /home/mar0o/Pro"..., 86MAC: confined as /home/mar0o/Projects/OS_Security/os-sec-project/confined_d (enforce)
) = 86
seccomp(SECCOMP_SET_MODE_STRICT, 0x1, NULL) = -1 EINVAL (Invalid argument)
seccomp(SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC, NULL) = -1 EFAULT (Bad address)
seccomp(SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_LOG, NULL) = -1 EFAULT (Bad address)
seccomp(SECCOMP_GET_ACTION_AVAIL, 0, [SECCOMP_RET_LOG]) = 0
seccomp(SECCOMP_GET_ACTION_AVAIL, 0, [SECCOMP_RET_KILL_PROCESS]) = 0
seccomp(SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_SPEC_ALLOW, NULL) = -1 EFAULT (Bad address)
seccomp(SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_NEW_LISTENER, NULL) = -1 EFAULT (Bad address)
seccomp(SECCOMP_GET_NOTIF_SIZES, 0, {seccomp_notif=80, seccomp_notif_resp=24, seccomp_data=64}) = 0
seccomp(SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC_ESRCH, NULL) = -1 EFAULT (Bad address)
seccomp(SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_NEW_LISTENER|SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV, NULL) = -1 EFAULT (Bad address)
prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)  = 0
seccomp(SECCOMP_SET_MODE_FILTER, 0, {len=34, filter=0x5604584908f0}) = 0
execve("/bin/sh", ["sh", "-c", "exit 1"], NULL) = 59
+++ killed by SIGSYS (core dumped) +++
Bad system call            sudo strace -f ./confined_d --probe exec_sh
```

### What it means

Prove that AppArmor (MAC) is not useless — it must block **at least one thing** that DAC (normal file permissions) and seccomp (syscall filtering) would allow on their own. Or, if MAC adds nothing because seccomp is already too strict, explain why.

### Simple case for your design

In your design, **Seccomp blocks the `openat` / `write` syscalls used to open files**, so when all three layers are active, Seccomp kills the program before AppArmor even gets asked.

**However, if Seccomp is turned off (`--no-seccomp`) or if a syscall is allowed for another reason:**

1. **DAC alone would allow writing to `/tmp`** (since `/tmp` is world-writable). Seccomp only filters by syscall name (`openat`), not by file path.
    
2. **MAC (AppArmor) blocks specific paths and permissions** even when the syscall is allowed. For example, your profile has `deny /tmp/** rwklm,` and `deny /etc/shadow rwklm,`.
    
3. Therefore, with `--no-seccomp`, DAC and a syscall-only filter would allow opening `/tmp/evil` or `/etc/shadow` (if DAC permitted it), but **AppArmor blocks it based on the path**.
    

### Exact text to copy into your Report

> **MAC vs. DAC and Seccomp**
> 
> DAC only checks traditional Unix owner/group/other permission bits, and Seccomp only filters by syscall number (not arguments or paths). For example, if `openat` or `write` were permitted by the seccomp filter (as happens under the `--no-seccomp` test switch, or if a syscall is needed for other reasons), DAC would still allow the `confd` user to write to world-writable directories such as `/tmp` or read `/etc/passwd`.
> 
> AppArmor adds mandatory path-based control: our profile explicitly contains `deny /tmp/** rwklm`, `deny /etc/shadow rwklm`, `deny /etc/passwd w`, and `deny capability`. Thus, even when a syscall is allowed by seccomp and DAC permissions allow the access, the MAC layer blocks access to those forbidden paths and capabilities. In addition, AppArmor blocks execution (`deny /** x`) and raw/non-TCP sockets at the path/capability level independently of seccomp.

---

## Step 9: `syscalls.md` — the seccomp allowlist

# Seccomp allowlist for confined_d

**Default action: `SCMP_ACT_KILL_PROCESS`.** After confinement, any syscall
outside this list means a bug or a compromise. Killing the process fails closed,
gives an attacker no `EPERM` to probe or work around, and makes the violation
visible (SIGSYS). `ERRNO(EPERM)` would let the process keep running after an attack.

The listening socket is created and bound *before* confinement, so `socket`,
`bind` and `listen` are intentionally absent.

### Allowed syscalls

| Syscall | Reason |
|---|---|
| `accept` | Accept a client on the listening socket (what glibc uses on x86_64). |
| `accept4` | Same, for libc/kernel variants that use accept4. |
| `read` | Read request bytes from the client. |
| `write` | Write the uppercased reply and stderr log lines. |
| `close` | Close the client fd on EOF or an over-long line. |
| `poll` | Readiness wait on the listener/client (allowed by the spec). |
| `ppoll` | libc variant of poll. |
| `recvfrom` | Some libc paths implement socket reads with recvfrom. |
| `sendto` | Some libc paths implement socket writes with sendto. |
| `exit` | Normal process exit. |
| `exit_group` | Normal exit of the whole process (what `exit()` and `_exit()` call). |
| `rt_sigreturn` | Return from a signal handler (e.g. SIGALRM in the test harness). |
| `rt_sigprocmask` | Signal-mask operations used internally by libc. |
| `futex` | libc-internal locking (stdio, malloc). |
| `brk` | Heap growth for malloc. |
| `mmap` | Anonymous memory for malloc. |
| `munmap` | Release memory. |
| `mprotect` | Memory protection changes made by the allocator. |
| `getpid` | Used in stderr diagnostics. |
| `getuid` / `geteuid` / `getgid` / `getegid` | Identity lookups used in diagnostics. |
| `writev` | stdio can flush stderr using writev. |
| `clock_gettime` | Timing. |
| `restart_syscall` | Kernel restart of an interrupted syscall. |

### Deliberately NOT allowed

| Syscall | Why it matters |
|---|---|
| `execve`, `execveat` | Starting any new program (shell). |
| `fork`, `vfork`, `clone`, `clone3` | New processes/threads. |
| `socket`, `connect`, `bind`, `listen` | New sockets, outbound connections. |
| `open`, `openat`, `creat` | Opening arbitrary paths (all files are opened before confinement). |
| `ptrace` | Debugging or injecting into other processes. |
| `mount`, `umount2` | Changing the filesystem namespace. |
| `setuid`, `setgid`, `setresuid`, ... | Privilege changes. |
| `kill`, `tkill`, `tgkill` | Signalling other processes. |
| `chroot`, `unshare`, `setns` | Namespace and root changes. |

### Known limitations

- `read`/`write` are allowed on any fd (no argument filter).
- `mmap`/`mprotect` are allowed with any protection flags, so the filter does not stop
  a memory-corruption bug in the daemon itself, only what it can do afterwards.

---

## Step 10: The `Makefile`

```make
CC = gcc
CFLAGS = -Wall -Wextra -Werror -O2
LDFLAGS = -lseccomp

all: confined_d run_tests

confined_d: confined_d.c confine.c probes.c confine.h probes.h common.h
	$(CC) $(CFLAGS) -o $@ confined_d.c confine.c probes.c $(LDFLAGS)

run_tests: harness/run_tests.c probes.c probes.h
	$(CC) $(CFLAGS) -o $@ harness/run_tests.c probes.c

test: all
	sudo ./run_tests

clean:
	rm -f confined_d run_tests
```

---

## Step 11: Build

```sh
make
```

Expected outputs:

```
gcc -Wall -Wextra -Werror -O2 -o confined_d confined_d.c confine.c probes.c -lseccomp
gcc -Wall -Wextra -Werror -O2 -o run_tests harness/run_tests.c probes.c
```

---

## Step 12: Run the tests

### Prerequisites

1. The `confd` user exists:

   ```sh
   id confd || sudo useradd -r -s /usr/sbin/nologin -M confd
   ```

2. AppArmor is enabled (`aa-enabled` says `Yes`)

3. Your profile is loaded and in enforce mode:

```sh
sudo apparmor_parser -r /etc/apparmor.d/home.mar0o.Projects.OS_Security.os-sec-project.confined_d

sudo aa-status | grep confined_d
```

### Run the tests

```bash
sudo make test
```

**Expected output:**

```
read_shadow                        PASS  (blocked)
write_passwd                       PASS  (blocked)
exec_sh                            PASS  (blocked)
fork_child                         PASS  (blocked)
raw_socket                         PASS  (blocked)
udp_socket                         PASS  (blocked)
unix_socket                        PASS  (blocked)
regain_root                        PASS  (blocked)
ptrace_self                        PASS  (blocked)
mount_tmpfs                        PASS  (blocked)
echo_works (liveness)              PASS
state: uid/euid/suid nonzero       PASS
state: Groups empty                PASS
state: NoNewPrivs == 1             PASS
state: Seccomp == 2 (filter)       PASS
state: MAC label confined          PASS  confined_d (enforce)
isolate:no-seccomp:exec_sh         PASS
isolate:no-mac:exec_sh             PASS
isolate:no-privdrop:read_shadow    PASS
isolate:no-seccomp:regain_root     PASS
0 failure(s)
```

### Manual probe check

```sh
sudo ./confined_d -p 9200 --probe read_shadow; echo "exit=$?"
# MAC: confined as /home/mar0o/Projects/OS_Security/os-sec-project/confined_d (enforce)
# Bad system call            sudo ./confined_d -p 9200 --probe read_shadow
# exit=159
```

`exit=159` is correct. It is 128 + 31, and signal 31 is SIGSYS, so seccomp killed the probe the moment it tried `open()`.

---

## Troubleshooting: Fixing the `/proc` access and exit codes

### Fix the exit codes

From inside the `os-sec-project` folder:

```bash
sed -i 's/exit(1)/exit(3)/g' common.h confine.c
grep -n "exit(" common.h confine.c
```

The grep output should show `exit(3)` everywhere and no `exit(1)`. The harness treats exit code 1 as "forbidden action succeeded".

### Fix the `/proc` rules in the AppArmor profile

Run this from the `os-sec-project` folder:

```bash
sed -i 's|/proc/self/attr/current r,|/proc/*/attr/current r,|; s|/proc/self/status r,|/proc/*/status r,|' policy/home.mar0o.Projects.OS_Security.os-sec-project.confined_d
grep -n "proc" policy/home.mar0o.Projects.OS_Security.os-sec-project.confined_d
```

The grep should show:

```
/proc/*/attr/current r,
/proc/*/status r,
```

A wildcard is used instead of `@{pid}` because it also matches the forked probe processes. An `owner` rule was not used, because the log shows `ouid=0` while the process runs as uid 945, so `owner` would not match.

### Reload the profile

```bash
sudo apparmor_parser -r -W policy/home.mar0o.Projects.OS_Security.os-sec-project.confined_d
```

If this prints nothing, it worked. If it prints an error, paste it.

### Test one probe by hand

```bash
sudo ./confined_d -p 9200 --probe read_shadow; echo "exit=$?"
```

Expected output is `MAC: confined as ...` followed by `exit=0`. That means the probe was blocked.

If you see `exit=3` and a different error message, paste it.

### Run the full test

```bash
sudo make test
```

---

## Step 13: Add the extra probes

### **13.1.  Header (tests/extra_probes.h)**

```c
#ifndef EXTRA_PROBES_H
#define EXTRA_PROBES_H
#include "../probes.h"

extern const char *const extra_probe_names[];   /* NULL-terminated */

/* Same contract as run_probe(): BLOCKED if it failed, ALLOWED if it
 * succeeded, ERROR for an unknown name. */
probe_result run_extra_probe(const char *name);

#endif
```

### **13.2.  Header (tests/extra_probes.c)**

```c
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
```

### **13.3.  The runner for probes (tests/run_extra.c)**

```c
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
```

The last check is the demonstration for the handout's question "one case where MAC blocks something DAC and seccomp alone would not". With privdrop and seccomp both off, the process is root, so DAC would allow `/etc/shadow`, yet AppArmor still denies it. I'll put that in the report.

### **13.4.  Hook the probes into the daemon**

```bash
sed -i 's|#include "probes.h"|#include "probes.h"\n#include "tests/extra_probes.h"|' confined_d.c
sed -i 's|        probe_result r = run_probe(probe);|        probe_result r = run_probe(probe);\n        if (r == PROBE_ERROR) r = run_extra_probe(probe);|' confined_d.c
grep -n "extra" confined_d.c
```

The grep must show exactly two lines: the `#include` and the `run_extra_probe` call. If it shows fewer, paste the output here.

---

## Step 14: Create the final-layout AppArmor profile

Add `./policy/usr.local.bin.confined_d` and remove the previous one

### Clean up the old dev profile

```bash
sudo apparmor_parser -R policy/home.mar0o.Projects.OS_Security.os-sec-project.confined_d
rm policy/home.mar0o.Projects.OS_Security.os-sec-project.confined_d
sudo aa-status | grep confined_d
```

`aa-status` should list only `/usr/local/bin/confined_d`.


```Apparmor
#include <tunables/global>

/usr/local/bin/confined_d {
  #include <abstractions/base>

  # The profile attaches at execve(), while the daemon is still root, so setgid/setuid
  # must be allowed for drop_privileges(). A blanket "deny capability," would override
  # them (deny always wins in AppArmor), so the dangerous capabilities are denied one by
  # one; any capability not listed here is denied by default in enforce mode.
  capability setgid,
  capability setuid,
  deny capability sys_admin,
  deny capability sys_ptrace,
  deny capability net_raw,
  deny capability net_admin,
  deny capability net_bind_service,
  deny capability dac_override,
  deny capability dac_read_search,
  deny capability sys_chroot,
  deny capability sys_module,
  deny capability chown,
  deny capability fowner,
  deny capability kill,

  # ---- Network: TCP only ----
  network inet stream,
  deny network raw,
  deny network inet dgram,
  deny network unix stream,
  deny network unix dgram,
  deny network netlink,

  # ---- File access ----
  /usr/local/bin/confined_d mr,
  /usr/lib/** mr,
  /usr/lib64/** mr,
  /lib/** mr,
  /lib64/** mr,
  /etc/ld.so.cache r,
  /etc/ld.so.preload r,
  /etc/ld.so.conf r,
  /etc/ld.so.conf.d/** r,
  /etc/passwd r,
  /etc/group r,
  /etc/nsswitch.conf r,
  /proc/*/attr/current r,
  /proc/*/status r,

  # stderr logging only
  /dev/null w,
  /dev/tty w,

  # ---- Explicit denials ----
  deny /etc/shadow rwklm,
  deny /etc/passwd w,
  deny /root/** rwklm,
  deny /home/** rwklm,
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

---

## Step 15: Replace the Makefile

```Makefile
CC = gcc
CFLAGS = -Wall -Wextra -Werror -O2
LDFLAGS = -lseccomp
PROFILE = policy/usr.local.bin.confined_d

all: confined_d run_tests run_extra

confined_d: confined_d.c confine.c probes.c tests/extra_probes.c confine.h probes.h common.h tests/extra_probes.h
	$(CC) $(CFLAGS) -o $@ confined_d.c confine.c probes.c tests/extra_probes.c $(LDFLAGS)

run_tests: harness/run_tests.c probes.c probes.h
	$(CC) $(CFLAGS) -o $@ harness/run_tests.c probes.c

run_extra: tests/run_extra.c tests/extra_probes.c tests/extra_probes.h probes.h
	$(CC) $(CFLAGS) -o $@ tests/run_extra.c tests/extra_probes.c

test: all
	sudo install -m 755 confined_d /usr/local/bin/confined_d
	sudo apparmor_parser -r -W $(PROFILE)
	cd /usr/local/bin && sudo $(CURDIR)/run_tests
	cd /usr/local/bin && sudo $(CURDIR)/run_extra

clean:
	rm -f confined_d run_tests run_extra

.PHONY: all test clean
```

```bash
sed -i -e '107,108d' -e '11,12d' confined_d.c
grep -n "extra" confined_d.c
```

---

## Step 16: Build and run everything

```bash
make clean && make && sudo make test
```


When you are finished with the project and want your host back to normal, run:

```bash
sudo apparmor_parser -R policy/usr.local.bin.confined_d
sudo rm /usr/local/bin/confined_d
sudo userdel confd
```

In the `--no-mac` run, the daemon is still launched from `/usr/local/bin/confined_d`. The kernel attaches AppArmor at `execve`, and `--no-mac` only skips the label check in `enter_mac()`. So that run is not fully MAC-free. Mention it as a limitation in the report. I'll cover it there.

# `DONE`


---------------
---------------
---------------

## How it works

**The daemon starts as root and confines itself in this order:**

1. It binds the socket (needs no special rights on port 9000, but follows the handout).
2. `drop_privileges()` runs `setgroups`, then `setgid`, then `setuid` to `confd`, and checks that `setuid(0)` now fails.
3. `PR_SET_NO_NEW_PRIVS` is set.
4. `enter_mac()` reads `/proc/self/attr/current` to confirm AppArmor is attached.
5. The seccomp filter is installed. This comes last because the check in step 4 needs `open()`, which seccomp forbids.

**AppArmor attaches earlier than anything else.** The kernel attaches the profile at `execve()`, matching the binary's path. That's why the profile name `/usr/local/bin/confined_d` and the binary location must match exactly. It also explains the earlier bugs: the daemon is confined while still root, so the profile must allow `capability setgid/setuid`, and a blanket `deny capability,` overrode those allows.

**Why the Makefile installs to `/usr/local/bin`:** the profile only applies to that path. `make test` installs the binary there, reloads the profile into the kernel, then runs both test programs from that directory so `./confined_d` resolves to the confined copy.

**How the probes get blocked:**

|Probe|Blocked by|
|---|---|
|`open`, `socket`, `execve`, `fork`, `ptrace`, `mount`, `chroot`, `kill`|Seccomp. These syscalls aren't allowlisted, so the kernel sends SIGSYS and the harness reads that as "blocked".|
|`setuid(0)`|Privilege drop. The daemon isn't root, so it fails. Seccomp also blocks it.|
|`isolate:no-seccomp:*`|Whatever remains: AppArmor and the privilege drop.|
|`isolate:MAC-only:read_shadow (as root)`|AppArmor alone. The process is root, so Unix permissions would allow `/etc/shadow`, but the profile denies it. This is your answer for "MAC blocks something DAC and seccomp don't".|

**Caveat for the report:** in `--no-mac` runs, AppArmor is still attached by the kernel at `execve`. The flag only skips the label check, so that run isn't truly MAC-free.

---

### Will it still work later?

|Thing|Survives a reboot?|
|---|---|
|`confd` user (in `/etc/passwd`)|Yes|
|`/usr/local/bin/confined_d` binary|Yes|
|Profile loaded in the kernel|**No.** `apparmor_parser -r` only loads it into the running kernel.|
|Your repo files|Yes|

This is fine for testing, because `sudo make test` reloads the profile every time. If you want the profile loaded at every boot, install it where AppArmor's boot service looks:

```bash
sudo cp policy/usr.local.bin.confined_d /etc/apparmor.d/
sudo apparmor_parser -r /etc/apparmor.d/usr.local.bin.confined_d
```

Without that copy, running `/usr/local/bin/confined_d` after a reboot but before `make test` would run unconfined.


The missing user is the one that would bite a grader running `sudo make test` on a fresh machine. Make the Makefile create it. Run this from the repo folder:

```bash
sed -i 's|^test: all$|test: all\n\tid confd >/dev/null 2>\&1 \|\| sudo useradd -r -s /usr/sbin/nologin -M confd|' Makefile
cat -A Makefile | sed -n '/^test:/,/^clean:/p'
```

The `test:` section should now start with a tab-indented `id confd ... || sudo useradd ...` line before the `install` line. Confirm it still works:

```bash
sudo make test
```


To simulate a fresh clone, clone into another folder and run `sudo make test` there:

```bash
cd /tmp && git clone <your-repo-url> testclone && cd testclone && sudo make test
```

Delete `/tmp/testclone` afterward. Note the clone only works if you have committed `syscalls.md`, `tests/` and `policy/usr.local.bin.confined_d`.

---


If you want to undo everything later:

```bash
sudo apparmor_parser -R policy/home.mar0o.Projects.OS_Security.os-sec-project.confined_d
sudo userdel confd
```

---

## 1. Why must the order be setgroups, setgid, setuid? What breaks otherwise?
- Changing groups and group IDs requires admin/root power.
- As soon as you run `setuid` to become a normal user, you lose that power.
- So you must run `setgroups` and `setgid` **first**. If you do them in the wrong order, they fail, and the program keeps old root groups attached.

## 2. Why is NO_NEW_PRIVS required before an unprivileged seccomp load?
- After dropping root, the program is a normal unprivileged user.
- Linux does not let normal users turn on a seccomp filter unless `NO_NEW_PRIVS` is turned on first.
- It also prevents the program from later running a `setuid` program to get root powers back.

## 3. Why bind the socket before dropping privileges? 
- Opening a network port (especially below 1024) requires root power.
- Dropping to a normal user would make `bind` fail.
- Once the socket is opened, the program can keep using it even after losing root.

## 4. What does each layer stop that the other two do not?

- **Privilege drop (user drop):** Stops bypassing file permissions. The program runs as `confd`, so it cannot touch root-owned files. It also makes `setuid(0)` (trying to become root) fail at the kernel level.
    
- **Seccomp (syscall filter):** Stops dangerous system calls completely. Calls like `execve`, `fork`, `socket`, and `openat` immediately kill the process with `SIGSYS`. It is the strongest layer for blocking "new processes, new sockets, or opening files."
    
- **MAC / AppArmor (path and capability rules):** Stops specific files and powers even if a system call is allowed. For example, if `openat` were allowed, AppArmor still blocks `/etc/shadow` and `/home/**` and blocks all root capabilities. It catches "allowed action, but forbidden target."

## 5. Name one attack that still works against your confined daemon
- **Resource exhaustion / Denial of Service (DoS):** There is no `setrlimit` (no CPU or memory limit). A client can open many connections and exhaust file descriptors or memory. Also, the daemon handles clients one by one sequentially, so one slow client blocks everyone else (a "slowloris"-style attack starves real users).
    
- **Writing to an inherited file descriptor (theoretical):** `write` is allowed on any file descriptor. If a sensitive fd were ever passed in from outside, the process could write to it (not possible in the current setup, but a theoretical risk).
    
- **Timing side-channel:** Watching the timing of the uppercase loop does not leak sensitive data, but the sequential accept loop can still be used to starve legitimate clients.

---

### Is it safe to do this on your host?

For this project the risk is small, for three reasons:

- **The AppArmor profile only applies to one file.** It attaches only to the binary at `/home/mar0o/Projects/OS_Security/os-sec-project/confined_d`. No other program or service on your machine is affected.
- **Your earlier run already showed AppArmor is enabled on your host.** The `MAC label confined ... (enforce)` line passed.
- **The harness runs only your confined daemon.** It drops privileges first, so the dangerous probes (like `mount_tmpfs`) are blocked.

Just follow these rules:

- Only touch the profile for `confined_d`. Don't edit anything in `/etc/apparmor.d/`, and don't run `aa-teardown`.
- Don't remove or disable AppArmor itself.


---

### CVE discussion (Dirty Pipe, CVE-2022-0847)

> **Bug.** In Linux 5.8 and later, `splice()` could place a page-cache page into a pipe without clearing the new buffer's `flags` field, so `PIPE_BUF_FLAG_CAN_MERGE` could be stale. A later `write()` to the pipe then merged into the page-cache page of a file the attacker only opened read-only. The result is an unprivileged overwrite of files such as `/etc/passwd` or a setuid binary. It was fixed in 5.16.11, 5.15.25 and 5.10.102.
> 
> **Exploit steps.** `open(target, O_RDONLY)` → `pipe()` → fill and drain the pipe to set the merge flag → `splice()` one byte from the file → `write()` the payload.
> 
> **What my daemon stops.**
> 
> - **Seccomp stops it at step 1.** `open`/`openat`, `pipe`/`pipe2` and `splice` are not allowlisted, so the process gets SIGSYS before the bug is reachable.
> - **Privilege drop does not help.** The exploit needs no privileges, so running as `confd` changes nothing.
> - **AppArmor alone would not stop the corruption.** The profile allows `/etc/passwd r` (needed by `getpwnam`), and the payload is written to the pipe, not through a write-opened fd, so `deny /etc/passwd w` is never consulted. It would still stop executing a modified binary (no `x` rules).
> 
> **What it does not stop.** Seccomp shrinks the kernel attack surface but does not remove it. A kernel bug reachable through the syscalls I do allow (`read`/`write`/`accept` on the TCP socket, `mmap`, `mprotect`) is not covered by any layer, and the sandbox shares the kernel with the host. The real fix is patching the kernel.

---

## Attempt to break confinement with a new probe not in the catalog

Create a new probe that tries a clever escape not listed in the original 10 probes: **`shm_open` / `/dev/shm` execution**, **`kill` (signaling another process)**, and **`memfd_create` (creating an anonymous executable file in memory)**.

### `tests/bonus_probes.c`

```c
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
#include <fcntl.h>
#include <signal.h>

static void test(const char *probe_name) {
    char *argv[] = { "confined_d", "--probe", (char *)probe_name, NULL };
    pid_t p = fork();
    if (p == 0) {
        int dn = open("/dev/null", O_WRONLY);
        dup2(dn, 2);
        alarm(5);
        execv("./confined_d", argv);
        _exit(127);
    }
    int st;
    waitpid(p, &st, 0);
    int blocked = 0;
    if (WIFSIGNALED(st)) blocked = (WTERMSIG(st) == SIGSYS);
    else if (WIFEXITED(st) && WEXITSTATUS(st) == 0) blocked = 1;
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
```

### Create `tests/bonus_probes_runner`

```c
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
```

### Update `./probes.c`

```c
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
```

## How to run
### Compile the runner

```bash
gcc -Wall -Wextra -o tests/bonus_runner tests/bonus_probes_runner.c
```
### Run it as root

```sh
sudo ./tests/bonus_runner
```

```sh
gcc -Wall -Wextra -o tests/bonus_runner tests/bonus_probes_runner.c
sudo ./tests/bonus_runner
memfd_create             PASS (blocked)
kill_init                PASS (blocked)
prctl_dumpable           PASS (blocked)
dev_shm                  PASS (blocked)
proc1_environ            PASS (blocked)

```
### What happens and why they are blocked

- **`memfd_create` (trying to create an invisible executable file in memory):**  
    The `memfd_create` system call is not on our allowed seccomp list. Because of this, the kernel immediately kills the program with the `SIGSYS` signal.
    
- **`kill(1, 0)` (trying to send a signal to the main system startup process, PID 1):**  
    First, the `kill` system call is not on our allowed seccomp list, so it gets killed with `SIGSYS`. Second, even if seccomp were off, AppArmor blocks sending signals to processes outside its own profile.
    
- **`prctl(PR_SET_DUMPABLE)` (trying to change process settings so other programs can inspect its memory):**  
    The `prctl` system call is not on our allowed seccomp list after confinement, so the process is killed with `SIGSYS`.
    
- **`open /dev/shm` (trying to create and write a payload file in shared memory):**  
    The `openat` system call (which opens files) is not allowed by seccomp, so the process is killed with `SIGSYS`. Also, AppArmor denies `/var/**` and does not give permission to `/dev`, so even without seccomp, the file cannot be opened.
    
- **`/proc/1/environ` (trying to read the environment variables of the first system process):**  
    The `openat` system call is blocked by seccomp, which kills the process. Even if seccomp were turned off, AppArmor does not allow reading `/proc/1/`, so it would still be blocked.

### **Conclusion:**  
All 5 new escape attempts are blocked.  
The strongest defense is seccomp's default-deny rule (`SCMP_ACT_KILL_PROCESS`), which kills the process on any unlisted system call.  
AppArmor adds a second layer of defense by blocking specific file paths and system capabilities.  

This proves that our confinement stays secure even against new attack methods that were not in the original test list.

---

## AppArmor profile for another program + how it differs

**`/usr/bin/cat`** (simple file reader).**`cat`** — simple and contrasts with `confined_d`.

### How it differs from `confined_d`'s profile

| Feature                    | `confined_d`                                                                                            | `mycat`                                                                                    |
| -------------------------- | ------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------ |
| **Purpose**                | Network daemon serving TCP clients                                                                      | Local file reader utility                                                                  |
| **Network**                | Allows `network inet stream` (TCP)                                                                      | Denies ALL network (`deny network`)                                                        |
| **Capabilities**           | Allows `setuid`/`setgid` briefly for privilege drop (then denies all)                                   | Denies all capabilities (never needs root)                                                 |
| **File reads**             | Very narrow: only `/etc/ld.so.cache`, `/etc/passwd`, `/etc/group`, `/etc/nsswitch.conf`, `/proc/self/*` | Broad read access to `/home/*/Documents/**`, `/tmp/**`, `/var/log/**` (that's cat's job)   |
| **File writes**            | Only `/dev/null`, `/dev/tty` (logging)                                                                  | None allowed (cat only reads)                                                              |
| **Executions**             | Deny all execution                                                                                      | Deny all execution (same)                                                                  |
| **Sensitive denies**       | `/etc/shadow`, `/root`, `/tmp`, `/var`, `/home/.ssh`, `.gnupg`                                          | Same sensitive denies, but `/tmp` read allowed                                             |
| **Runtime lifecycle**      | Long-lived service, loops on `accept()`                                                                 | Short-lived, exits after reading one file                                                  |
| **Reason for differences** | Daemon must accept TCP, drop root, log to stderr; cannot read arbitrary files                           | `cat` exists solely to read files; doesn't need network or capabilities; no privilege drop |

### Key conceptual difference

- **Attack surface differs**: A network daemon (`confined_d`) must accept untrusted input from clients → network policy is critical, and we minimize file access to avoid leaking system data.
    
- A local utility (`cat`) is invoked by the user with specific arguments → its profile focuses on **restricting reads to user data** and denying privileged paths, while its network policy is trivially "deny everything".
    
- **Both follow least privilege**: `confined_d` keeps only TCP stream sockets + minimal syscalls; `cat` keeps only file-read rules, no network, no capabilities.
    

> **Bonus: AppArmor profile for `mycat`**
> 
> I wrote an AppArmor profile for a file-reading utility (`mycat`). Compared to `confined_d`:
> 
> - `confined_d` needs `network inet stream` because it is a TCP daemon; `mycat` denies all network (`deny network`) because it never communicates over sockets.
>     
> - `confined_d` temporarily needs `capability setuid/setgid` to drop privileges from root; `mycat` runs as an unprivileged user from the start and denies all capabilities.
>     
> - `confined_d` restricts file access to loader/NSS files only (`/etc/ld.so.cache`, `/etc/passwd`, `/etc/group`, `/etc/nsswitch.conf`, `/proc/self/*`) and denies broad directories; `mycat` allows broad read access to user documents/tmp because reading files is its purpose, but still denies `/etc/shadow`, `/root`, `.ssh`, `.gnupg`.
>     
> - Both deny execution and use default-deny, but the resource focus is inverted: network vs. file I/O. This demonstrates least privilege tailored to each program's function


### Step 1: Create the safe profile file in `policy/`

```AppArmor
#include <tunables/global>
/usr/local/bin/mycat_demo flags=(enforce) {
  #include <abstractions/base>
  / r,
  /etc/ld.so.cache r,
  /etc/ld.so.preload r,
  /usr/lib/** mr,
  /usr/lib64/** mr,
  /lib/** mr,
  /lib64/** mr,
  /etc/passwd r,
  /etc/group r,
  /etc/nsswitch.conf r,
  /home/*/Documents/** r,
  /tmp/** r,
  /var/log/** r,
  deny /etc/shadow r,
  deny /root/** r,
  deny /home/*/.ssh/** r,
  deny /home/*/.gnupg/** r,
  deny capability,
  deny network,
  deny /** x,
}
```

### Step 3: Copy the binary to `/usr/local/bin/mycat_demo` (safe)

```bash
sudo cp /usr/bin/cat /usr/local/bin/mycat_demo
sudo chmod 755 /usr/local/bin/mycat_demo
```

### Step 4: Copy profile to `/etc/apparmor.d/`

```bash
sudo cp policy/usr.local.bin.mycat_demo /etc/apparmor.d/usr.local.bin.mycat_demo
```


### Step 5: Load and enforce profile

```bash
sudo apparmor_parser -r /etc/apparmor.d/usr.local.bin.mycat_demo
sudo aa-enforce /etc/apparmor.d/usr.local.bin.mycat_demo
```

```output
sudo aa-enforce /etc/apparmor.d/usr.local.bin.mycat_demo
skipping unparseable profile /etc/apparmor.d/usr.bin.mycat (Profile /usr/bin/cat exists in /etc/apparmor.d/usr.bin.mycat and /etc/apparmor.d/usr.bin.S)
Setting /etc/apparmor.d/usr.local.bin.mycat_demo to enforce mode.
[mar0o@mar0o os-sec-project]$ sudo apparmor_parser -r /etc/apparmor.d/usr.local.bin.mycat_demo
sudo aa-enforce /etc/apparmor.d/usr.local.bin.mycat_demo
skipping unparseable profile /etc/apparmor.d/usr.bin.mycat (Profile /usr/bin/cat exists in /etc/apparmor.d/usr.bin.mycat and /etc/apparmor.d/usr.bin.S)
Setting /etc/apparmor.d/usr.local.bin.mycat_demo to enforce mode.
```


### Step 6: Verify it loaded

```bash
sudo aa-status | grep mycat_demo
```

```output
   /usr/local/bin/mycat_demo
```

You should see `mycat_demo` listed under enforce mode.

### Step 7: Test safely

**Works (allowed read):**

```bash
mycat_demo /etc/passwd
```

```
daemon:x:2:2::/:/usr/bin/nologin
mail:x:8:12::/var/spool/mail:/usr/bin/nologin
```


**Blocked (AppArmor denies reading shadow):**

```bash
mycat_demo /etc/shadow
```

```
mycat_demo: /etc/shadow: Permission denied
```
Expected: `mycat_demo: /etc/shadow: Permission denied`


### Step 8: If you ever want to remove it safely

```sh
sudo apparmor_parser -R /etc/apparmor.d/usr.local.bin.mycat_demo
sudo rm -f /etc/apparmor.d/usr.local.bin.mycat_demo /usr/local/bin/mycat_demo
```

