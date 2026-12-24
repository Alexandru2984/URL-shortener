#include "pow.h"
#include "ratelimit.h"
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define POW_BITS 17
#define POW_LIFETIME_SECONDS 300
#define MAC_HEX_LEN 32U

static unsigned char pow_key[32];
static int pow_key_ready = 0;
static pthread_once_t pow_once = PTHREAD_ONCE_INIT;

static void init_key(void) {
    pow_key_ready = RAND_bytes(pow_key, (int)sizeof(pow_key)) == 1;
}

static int sign(const char *payload, size_t payload_len, char mac_hex[MAC_HEX_LEN + 1U]) {
    unsigned char mac[EVP_MAX_MD_SIZE];
    unsigned int mac_len = 0;
    pthread_once(&pow_once, init_key);
    if (!pow_key_ready || !HMAC(EVP_sha256(), pow_key, (int)sizeof(pow_key),
                                (const unsigned char *)payload, payload_len, mac, &mac_len)) return -1;
    for (size_t i = 0; i < MAC_HEX_LEN / 2U; i++) snprintf(mac_hex + i * 2U, 3U, "%02x", mac[i]);
    return 0;
}

int pow_issue(char *challenge_out, size_t challenge_len, int *bits_out) {
    unsigned char nonce[8];
    char mac[MAC_HEX_LEN + 1U];
    if (RAND_bytes(nonce, (int)sizeof(nonce)) != 1) return -1;
    unsigned long long value = 0;
    memcpy(&value, nonce, sizeof(nonce));
    int len = snprintf(challenge_out, challenge_len, "%lld.%016llx",
                       (long long)time(NULL) + POW_LIFETIME_SECONDS, value);
    if (len < 0 || (size_t)len + 1U + MAC_HEX_LEN >= challenge_len ||
        sign(challenge_out, (size_t)len, mac) != 0) return -1;
    snprintf(challenge_out + len, challenge_len - (size_t)len, ".%s", mac);
    *bits_out = POW_BITS;
    return 0;
}

int pow_verify(const char *challenge, const char *solution) {
    if (!challenge || !solution || strnlen(challenge, POW_CHALLENGE_LEN) >= POW_CHALLENGE_LEN) return -1;
    size_t solution_len = strnlen(solution, 21U);
    if (solution_len == 0 || solution_len > 20U || strspn(solution, "0123456789") != solution_len) return -1;

    const char *mac = strrchr(challenge, '.');
    char expected[MAC_HEX_LEN + 1U];
    if (!mac || strlen(mac + 1) != MAC_HEX_LEN ||
        sign(challenge, (size_t)(mac - challenge), expected) != 0 ||
        CRYPTO_memcmp(expected, mac + 1, MAC_HEX_LEN) != 0) return -1;
    if (strtoll(challenge, NULL, 10) < (long long)time(NULL)) return -1;

    char input[POW_CHALLENGE_LEN + 24U];
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int digest_len = 0;
    int input_len = snprintf(input, sizeof(input), "%s:%s", challenge, solution);
    if (input_len < 0 || (size_t)input_len >= sizeof(input) ||
        EVP_Digest(input, (size_t)input_len, digest, &digest_len, EVP_sha256(), NULL) != 1) return -1;
    for (int bit = 0; bit < POW_BITS; bit++) {
        if ((digest[bit / 8] >> (7 - bit % 8)) & 1) return -1;
    }

    // The window outlives the challenge, so a solution cannot be replayed.
    char key[POW_CHALLENGE_LEN + 8U];
    snprintf(key, sizeof(key), "pow:%s", challenge);
    return rate_limit_hit(key, 1, POW_LIFETIME_SECONDS * 2);
}
