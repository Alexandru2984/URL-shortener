#include "threats.h"
#include "utils.h"
#include <ctype.h>
#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#define MAX_THREATS 4000000U
#define MAX_HOST_LEN 253U

// Only a 64-bit hash of every name is kept: 8 bytes each, and with a million names the
// chance that an unrelated host collides is below one in ten trillion.
static struct {
    uint64_t *hashes;
    size_t count;
    time_t updated_at;
} list;
static pthread_rwlock_t list_lock = PTHREAD_RWLOCK_INITIALIZER;

// Touched only by the thread that loads the list.
static char list_path[512];
static struct stat loaded_file;

static uint64_t hash_name(const char *name, size_t len) {
    uint64_t hash = 0xcbf29ce484222325ULL; // FNV-1a
    for (size_t i = 0; i < len; i++) {
        hash ^= (uint64_t)(unsigned char)name[i];
        hash *= 0x100000001b3ULL;
    }
    return hash;
}

static int compare_hashes(const void *a, const void *b) {
    uint64_t x = *(const uint64_t *)a;
    uint64_t y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}

// Lowercases a line in place. Returns its length, or 0 for comments and anything that is
// not a host name with at least one dot.
static size_t clean_line(char *line) {
    size_t len = strcspn(line, "\r\n");
    int dots = 0;
    if (len < 3U || len > MAX_HOST_LEN || line[0] == '.' || line[len - 1U] == '.') return 0;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)line[i];
        if (c == '.') dots++;
        else if (!isalnum(c) && c != '-' && c != '_') return 0;
        line[i] = (char)tolower(c);
    }
    line[len] = '\0';
    return dots ? len : 0;
}

static long load_file(void) {
    FILE *file = fopen(list_path, "re");
    struct stat info;
    if (!file || fstat(fileno(file), &info) != 0 || !S_ISREG(info.st_mode)) {
        log_error("Cannot read the phishing list: %s", file ? "not a regular file" : strerror(errno));
        if (file) fclose(file);
        return -1;
    }

    uint64_t *hashes = NULL;
    size_t count = 0;
    size_t capacity = 0;
    int failed = 0;
    char line[512];
    while (!failed && count < MAX_THREATS && fgets(line, sizeof(line), file)) {
        size_t len = clean_line(line);
        if (len == 0) continue;
        if (count == capacity) {
            size_t wanted = capacity ? capacity * 2U : 65536U;
            uint64_t *grown = realloc(hashes, wanted * sizeof(*grown));
            if (!grown) { failed = 1; break; }
            hashes = grown;
            capacity = wanted;
        }
        hashes[count++] = hash_name(line, len);
    }
    failed |= ferror(file);
    fclose(file);
    loaded_file = info; // a bad file is reported once, not on every refresh
    if (failed || count == 0) {
        log_error("The phishing list is empty or unreadable and was ignored");
        free(hashes);
        return -1;
    }
    qsort(hashes, count, sizeof(*hashes), compare_hashes);

    pthread_rwlock_wrlock(&list_lock);
    uint64_t *old = list.hashes;
    list.hashes = hashes;
    list.count = count;
    list.updated_at = info.st_mtime;
    pthread_rwlock_unlock(&list_lock);
    free(old);
    log_message("Phishing list loaded: %zu domains", count);
    return (long)count;
}

long threats_init(const char *path) {
    int len = snprintf(list_path, sizeof(list_path), "%s", path ? path : "");
    if (len <= 0 || (size_t)len >= sizeof(list_path)) {
        list_path[0] = '\0';
        return -1;
    }
    return load_file();
}

int threats_refresh(void) {
    struct stat info;
    if (!list_path[0] || stat(list_path, &info) != 0) return 0;
    if (info.st_ino == loaded_file.st_ino && info.st_size == loaded_file.st_size &&
        info.st_mtime == loaded_file.st_mtime) return 0;
    return load_file() > 0;
}

int is_threat_host(const char *host, char *matched_out, size_t matched_len) {
    char name[256];
    size_t len = host ? strnlen(host, sizeof(name)) : 0;
    if (len == 0 || len >= sizeof(name)) return 0;
    for (size_t i = 0; i < len; i++) name[i] = (char)tolower((unsigned char)host[i]);
    if (name[len - 1U] == '.') len--;
    name[len] = '\0';

    int matched = 0;
    pthread_rwlock_rdlock(&list_lock);
    // "a.b.example.com", then "b.example.com", then "example.com", never "com".
    for (const char *part = name; list.count > 0 && strchr(part, '.'); part = strchr(part, '.') + 1) {
        uint64_t key = hash_name(part, strlen(part));
        if (bsearch(&key, list.hashes, list.count, sizeof(key), compare_hashes)) {
            if (matched_out) snprintf(matched_out, matched_len, "%s", part);
            matched = 1;
            break;
        }
    }
    pthread_rwlock_unlock(&list_lock);
    return matched;
}

int is_threat_url(const char *url) {
    char host[256];
    return url && extract_url_hostname(url, host, sizeof(host)) && is_threat_host(host, NULL, 0);
}

int is_shortener_host(const char *host) {
    static const char *const known[] = {
        "1url.com", "adf.ly", "bit.do", "bit.ly", "bl.ink", "buff.ly", "clck.ru", "cutt.ly", "cutt.us",
        "da.gd", "dub.sh", "gg.gg", "goo.gl", "is.gd", "j.mp", "kutt.it", "lnkd.in", "me2.do", "ouo.io",
        "ow.ly", "qrco.de", "rb.gy", "rebrand.ly", "s.id", "shorte.st", "shorturl.at", "soo.gd", "t.co",
        "t.ly", "tiny.cc", "tiny.one", "tinyurl.com", "u.to", "urlz.fr", "v.gd", "x.gd"
    };
    if (!host) return 0;
    for (size_t i = 0; i < sizeof(known) / sizeof(known[0]); i++) {
        if (match_domain_pattern(host, known[i])) return 1;
    }
    return 0;
}

size_t threats_count(void) {
    pthread_rwlock_rdlock(&list_lock);
    size_t count = list.count;
    pthread_rwlock_unlock(&list_lock);
    return count;
}

time_t threats_updated_at(void) {
    pthread_rwlock_rdlock(&list_lock);
    time_t updated_at = list.updated_at;
    pthread_rwlock_unlock(&list_lock);
    return updated_at;
}
