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
