#define _GNU_SOURCE
#include <arpa/inet.h>
#include <getopt.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#include "common.h"
#include "confine.h"
#include "probes.h"
#include "tests/extra_probes.h"
#include <ctype.h>

static int make_listener(int port)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) die("socket");
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);

    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(port) };
    inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
    if (bind(fd, (struct sockaddr *)&a, sizeof a) < 0) die("bind");
    if (listen(fd, 8) < 0) die("listen");
    return fd;
}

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

int main(int argc, char **argv)
{
    int port = 9000;
    const char *probe = NULL;
    struct confine_opts o = { .user = "confd" };

    enum { OPT_PROBE = 256, OPT_NOSEC, OPT_NOMAC, OPT_NOPD };
    static const struct option longopts[] = {
        { "probe",        required_argument, 0, OPT_PROBE },
        { "no-seccomp",   no_argument,       0, OPT_NOSEC },
        { "no-mac",       no_argument,       0, OPT_NOMAC },
        { "no-privdrop",  no_argument,       0, OPT_NOPD  },
        { 0 }
    };

    int c;
    while ((c = getopt_long(argc, argv, "p:", longopts, NULL)) != -1) {
        switch (c) {
        case 'p':       port = atoi(optarg);  break;
        case OPT_PROBE: probe = optarg;       break;
        case OPT_NOSEC: o.no_seccomp = true;  break;
        case OPT_NOMAC: o.no_mac = true;      break;
        case OPT_NOPD:  o.no_privdrop = true; break;
        default: return 2;
        }
    }

    int lfd = make_listener(port);   /* bind before dropping privileges */
    confine(&o);

    if (probe) {
        probe_result r = run_probe(probe);
        if (r == PROBE_ERROR) r = run_extra_probe(probe);
        fflush(stderr);
        _exit((int)r);               /* SIGSYS death is read as BLOCKED by the harness */
    }
    serve(lfd);
    return 0;
}



