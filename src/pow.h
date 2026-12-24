#ifndef POW_H
#define POW_H

#include <stddef.h>

// Proof-of-work challenges for anonymous creation. The server keeps no state per
// challenge: each one is signed with a per-process key and carries its own expiry.
#define POW_CHALLENGE_LEN 128

int pow_issue(char *challenge_out, size_t challenge_len, int *bits_out);

// Accepts each solved challenge once. Returns 0 when valid, -1 otherwise.
int pow_verify(const char *challenge, const char *solution);

#endif
