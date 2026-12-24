#ifndef THREATS_H
#define THREATS_H

#include <stddef.h>
#include <time.h>

// Local copy of a phishing domain list, one host per line. A separate job refreshes the
// file, because this process has no outbound network access.

// Remembers the path and loads the file. Returns the number of domains, or -1 when the file
// cannot be used; the service then runs without a list.
long threats_init(const char *path);
// Loads the file again when it changed. Returns 1 after a reload. A bad file is ignored and
// the domains already in memory stay in use.
int threats_refresh(void);

// Matches a host or any of its parent domains. matched_out, optional, receives the listed name.
int is_threat_host(const char *host, char *matched_out, size_t matched_len);
int is_threat_url(const char *url);

// Hosts of other link shorteners, which hide the real destination from every check here.
int is_shortener_host(const char *host);

size_t threats_count(void);
time_t threats_updated_at(void);

#endif
