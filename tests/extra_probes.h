#ifndef EXTRA_PROBES_H
#define EXTRA_PROBES_H
#include "../probes.h"

extern const char *const extra_probe_names[];   /* NULL-terminated */

/* Same contract as run_probe(): BLOCKED if it failed, ALLOWED if it
 * succeeded, ERROR for an unknown name. */
probe_result run_extra_probe(const char *name);

#endif
