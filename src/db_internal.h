#ifndef DB_INTERNAL_H
#define DB_INTERNAL_H

#include <sqlite3.h>

// Every multi-statement operation on the shared connection holds SQLite's own recursive
// mutex, so transactions and sqlite3_changes() from different threads cannot interleave.
struct db_guard {
    sqlite3_mutex *mutex;
};
struct db_guard db_guard_acquire(void);
void db_guard_release(const struct db_guard *guard);

#define DB_GUARD() \
    const struct db_guard db_guard __attribute__((cleanup(db_guard_release), unused)) = db_guard_acquire()

int db_exec(const char *label, const char *sql);
void bind_optional_text(sqlite3_stmt *stmt, int index, const char *value);
// Keyed hash of an address, so records can be deduplicated without storing it.
int hash_visitor_ip(const char *ip, char *hash_out, size_t hash_out_len);

#endif
