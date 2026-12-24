#ifndef RATELIMIT_H
#define RATELIMIT_H

#include <stddef.h>

// In-memory sliding-window counters. Keys are hashed with a per-process secret, so
// client addresses never reach the disk and cannot be used to force collisions.

// Returns 0 when the request is allowed (and counted), -1 when the limit is reached.
int rate_limit_hit(const char *key, int max_requests, int window_seconds);

// Same check without counting the request.
int rate_limit_peek(const char *key, int max_requests, int window_seconds);

// One-minute window, kept as the common case.
int check_rate_limit(const char *key, int max_requests_per_min);

// Normalizes an address for limiting: IPv6 clients are grouped by /64.
void rate_limit_client_key(const char *ip, char *key_out, size_t key_out_len);

// Bounds concurrent PBKDF2 work so password checks cannot starve redirects.
int kdf_slot_acquire(void);
void kdf_slot_release(void);

#endif
