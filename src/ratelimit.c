#include "ratelimit.h"
#include <arpa/inet.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#define TABLE_SETS 2048U
#define SET_WAYS 8U
#define KDF_SLOTS 2

struct counter {
    uint64_t key;
    int64_t window_start;
    int32_t window_seconds;
    int32_t current;
    int32_t previous;
};

static struct counter table[TABLE_SETS][SET_WAYS];
static unsigned char table_secret[16];
static int table_ready = 0;
static int kdf_active = 0;
static pthread_mutex_t table_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t kdf_mutex = PTHREAD_MUTEX_INITIALIZER;

static int64_t monotonic_seconds(void) {
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) return 0;
    return (int64_t)now.tv_sec;
}

static int hash_key(const char *key, int window_seconds, uint64_t *hash_out) {
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int digest_len = 0;
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx) return -1;
    int ok = EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) == 1 &&
             EVP_DigestUpdate(ctx, table_secret, sizeof(table_secret)) == 1 &&
             EVP_DigestUpdate(ctx, &window_seconds, sizeof(window_seconds)) == 1 &&
             EVP_DigestUpdate(ctx, key, strlen(key)) == 1 &&
             EVP_DigestFinal_ex(ctx, digest, &digest_len) == 1;
    EVP_MD_CTX_free(ctx);
    if (!ok) return -1;
    memcpy(hash_out, digest, sizeof(*hash_out));
    if (*hash_out == 0) *hash_out = 1; // zero marks an empty slot
    return 0;
}

static struct counter *find_counter(uint64_t key, int window_seconds, int64_t now) {
    struct counter *set = table[key % TABLE_SETS];
    struct counter *victim = &set[0];
    for (size_t i = 0; i < SET_WAYS; i++) {
        if (set[i].key == key) return &set[i];
        if (set[i].key == 0) {
            if (victim->key != 0) victim = &set[i];
        } else if (victim->key != 0 &&
                   set[i].window_start + set[i].window_seconds <
                   victim->window_start + victim->window_seconds) {
            victim = &set[i];
        }
    }
    victim->key = key;
    victim->window_start = now;
    victim->window_seconds = window_seconds;
    victim->current = 0;
    victim->previous = 0;
    return victim;
}

static int evaluate(const char *key, int max_requests, int window_seconds, int count_request) {
    if (!key || !key[0] || max_requests < 1 || window_seconds < 1) return -1;

    pthread_mutex_lock(&table_mutex);
    if (!table_ready) table_ready = RAND_bytes(table_secret, (int)sizeof(table_secret)) == 1;
    uint64_t hash = 0;
    if (!table_ready || hash_key(key, window_seconds, &hash) != 0) {
        pthread_mutex_unlock(&table_mutex);
        return -1;
    }

    int64_t now = monotonic_seconds();
    struct counter *entry = find_counter(hash, window_seconds, now);
    int64_t elapsed = now - entry->window_start;
    if (elapsed >= window_seconds) {
        entry->previous = elapsed < 2 * (int64_t)window_seconds ? entry->current : 0;
        entry->current = 0;
        entry->window_start += (elapsed / window_seconds) * window_seconds;
        elapsed = now - entry->window_start;
    }

    // Weight the previous window by how much of it still overlaps the sliding one.
    int64_t carried = (int64_t)entry->previous * (window_seconds - elapsed) / window_seconds;
    int allowed = carried + entry->current < max_requests;
    if (allowed && count_request) entry->current++;
    pthread_mutex_unlock(&table_mutex);
    return allowed ? 0 : -1;
}

int rate_limit_hit(const char *key, int max_requests, int window_seconds) {
    return evaluate(key, max_requests, window_seconds, 1);
}

int rate_limit_peek(const char *key, int max_requests, int window_seconds) {
    return evaluate(key, max_requests, window_seconds, 0);
}

int check_rate_limit(const char *key, int max_requests_per_min) {
    return rate_limit_hit(key, max_requests_per_min, 60);
}

void rate_limit_client_key(const char *ip, char *key_out, size_t key_out_len) {
    if (!key_out || key_out_len == 0) return;
    struct in6_addr v6;
    if (ip && inet_pton(AF_INET6, ip, &v6) == 1 && !IN6_IS_ADDR_V4MAPPED(&v6)) {
        memset(v6.s6_addr + 8, 0, 8U);
        char prefix[INET6_ADDRSTRLEN];
        if (inet_ntop(AF_INET6, &v6, prefix, sizeof(prefix))) {
            snprintf(key_out, key_out_len, "%s/64", prefix);
            return;
        }
    }
    snprintf(key_out, key_out_len, "%s", ip && ip[0] ? ip : "unknown");
}

int kdf_slot_acquire(void) {
    pthread_mutex_lock(&kdf_mutex);
    int granted = kdf_active < KDF_SLOTS;
    if (granted) kdf_active++;
    pthread_mutex_unlock(&kdf_mutex);
    return granted ? 0 : -1;
}

void kdf_slot_release(void) {
    pthread_mutex_lock(&kdf_mutex);
    if (kdf_active > 0) kdf_active--;
    pthread_mutex_unlock(&kdf_mutex);
}
