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
