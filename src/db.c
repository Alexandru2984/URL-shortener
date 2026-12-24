#include "db.h"
#include "db_internal.h"
#include "extras.h"
#include "threats.h"
#include "utils.h"
#include <cjson/cJSON.h>
#include <ctype.h>
#include <limits.h>
#include <openssl/crypto.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>

sqlite3 *db = NULL;

static const char *analytics_hmac_key = NULL;

#define ANALYTICS_HASH_PREFIX "hmac-sha256:v1:"
#define ANALYTICS_HASH_LEN 80U

struct db_guard db_guard_acquire(void) {
    struct db_guard guard = { .mutex = db ? sqlite3_db_mutex(db) : NULL };
    sqlite3_mutex_enter(guard.mutex);
    return guard;
}

void db_guard_release(const struct db_guard *guard) {
    sqlite3_mutex_leave(guard->mutex);
}

int hash_visitor_ip(const char *ip, char *hash_out, size_t hash_out_len) {
    if (!analytics_hmac_key || !analytics_hmac_key[0] || !ip || !ip[0] ||
        hash_out_len < ANALYTICS_HASH_LEN || strlen(analytics_hmac_key) > (size_t)INT_MAX) {
        return -1;
    }

    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int digest_len = 0;
    if (!HMAC(EVP_sha256(), analytics_hmac_key, (int)strlen(analytics_hmac_key),
              (const unsigned char *)ip, strlen(ip), digest, &digest_len) || digest_len != 32U) {
        OPENSSL_cleanse(digest, sizeof(digest));
        return -1;
    }

    static const char hex[] = "0123456789abcdef";
    const size_t prefix_len = sizeof(ANALYTICS_HASH_PREFIX) - 1U;
    memcpy(hash_out, ANALYTICS_HASH_PREFIX, prefix_len);
    for (size_t i = 0; i < digest_len; i++) {
        hash_out[prefix_len + i * 2U] = hex[digest[i] >> 4U];
        hash_out[prefix_len + i * 2U + 1U] = hex[digest[i] & 0x0fU];
    }
    hash_out[prefix_len + digest_len * 2U] = '\0';
    OPENSSL_cleanse(digest, sizeof(digest));
    return 0;
}

// Empty strings and NULL both mean "no value" in the schema.
void bind_optional_text(sqlite3_stmt *stmt, int index, const char *value) {
    if (value && value[0]) sqlite3_bind_text(stmt, index, value, -1, SQLITE_TRANSIENT);
    else sqlite3_bind_null(stmt, index);
}

int db_exec(const char *label, const char *sql) {
    char *error_message = NULL;
    int rc = sqlite3_exec(db, sql, NULL, NULL, &error_message);
    if (rc != SQLITE_OK) {
        log_error("Database %s failed: %s", label, error_message ? error_message : sqlite3_errmsg(db));
        sqlite3_free(error_message);
        return -1;
    }
    return 0;
}

static int table_has_column(const char *table, const char *column) {
    char sql[96];
    int sql_len = snprintf(sql, sizeof(sql), "PRAGMA table_info(%s);", table);
    if (sql_len < 0 || (size_t)sql_len >= sizeof(sql)) return 0;

    sqlite3_stmt *statement = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &statement, NULL) != SQLITE_OK) return 0;

    int found = 0;
    while (sqlite3_step(statement) == SQLITE_ROW) {
        const unsigned char *name = sqlite3_column_text(statement, 1);
        if (name && strcmp((const char *)name, column) == 0) {
            found = 1;
            break;
        }
    }
    sqlite3_finalize(statement);
    return found;
}

static int ensure_table_column(const char *table, const char *column, const char *definition) {
    if (table_has_column(table, column)) return 0;

    char sql[192];
    int sql_len = snprintf(sql, sizeof(sql), "ALTER TABLE %s ADD COLUMN %s %s;", table, column, definition);
    if (sql_len < 0 || (size_t)sql_len >= sizeof(sql)) return -1;
    return db_exec("schema migration", sql);
}

static int looks_like_legacy_salted_hash(const char *value) {
    if (!value || strlen(value) != 97U || value[32] != ':') return 0;
    for (size_t i = 0; i < 97U; i++) {
        if (i == 32U) continue;
        char c = value[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
              (c >= 'A' && c <= 'F'))) {
            return 0;
        }
    }
    return 1;
}

static int migrate_plaintext_passwords(void) {
    static const char select_sql[] =
        "SELECT id, password FROM links WHERE password IS NOT NULL AND password != '';";
    static const char update_sql[] = "UPDATE links SET password = ? WHERE id = ?;";
    sqlite3_stmt *select_statement = NULL;
    sqlite3_stmt *update_statement = NULL;
    int migrated = 0;

    if (db_exec("begin password migration", "BEGIN IMMEDIATE;") != 0) return -1;
    if (sqlite3_prepare_v2(db, select_sql, -1, &select_statement, NULL) != SQLITE_OK ||
        sqlite3_prepare_v2(db, update_sql, -1, &update_statement, NULL) != SQLITE_OK) {
        log_error("Could not prepare password migration: %s", sqlite3_errmsg(db));
        sqlite3_finalize(select_statement);
        sqlite3_finalize(update_statement);
        db_exec("rollback password migration", "ROLLBACK;");
        return -1;
    }

    int rc;
    while ((rc = sqlite3_step(select_statement)) == SQLITE_ROW) {
        sqlite3_int64 id = sqlite3_column_int64(select_statement, 0);
        const unsigned char *stored_value = sqlite3_column_text(select_statement, 1);
        if (!stored_value) continue;

        const char *stored_password = (const char *)stored_value;
        if (strncmp(stored_password, "pbkdf2-sha256$", 14U) == 0 ||
            looks_like_legacy_salted_hash(stored_password)) {
            continue;
        }

        char password_hash[128];
        if (hash_password(stored_password, password_hash, sizeof(password_hash)) != 0) {
            log_error("Could not hash a legacy password during migration");
            sqlite3_finalize(select_statement);
            sqlite3_finalize(update_statement);
            db_exec("rollback password migration", "ROLLBACK;");
            return -1;
        }

        sqlite3_reset(update_statement);
        sqlite3_clear_bindings(update_statement);
        sqlite3_bind_text(update_statement, 1, password_hash, -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(update_statement, 2, id);
        OPENSSL_cleanse(password_hash, sizeof(password_hash));
        if (sqlite3_step(update_statement) != SQLITE_DONE) {
            log_error("Could not update a migrated password: %s", sqlite3_errmsg(db));
            sqlite3_finalize(select_statement);
            sqlite3_finalize(update_statement);
            db_exec("rollback password migration", "ROLLBACK;");
            return -1;
        }
        migrated++;
    }
    sqlite3_finalize(select_statement);
    sqlite3_finalize(update_statement);
    if (rc != SQLITE_DONE || db_exec("commit password migration", "COMMIT;") != 0) {
        db_exec("rollback password migration", "ROLLBACK;");
        return -1;
    }

    if (migrated > 0) log_message("Migrated %d plaintext link password(s) to PBKDF2", migrated);
    return 0;
}

static int anonymize_existing_visits(void) {
    static const char select_sql[] =
        "SELECT id, ip FROM visits WHERE ip IS NOT NULL AND ip NOT LIKE '" ANALYTICS_HASH_PREFIX "%';";
    static const char update_sql[] = "UPDATE visits SET ip = ?, user_agent = NULL WHERE id = ?;";
    sqlite3_stmt *select_statement = NULL;
    sqlite3_stmt *update_statement = NULL;
    int migrated = 0;

    if (db_exec("begin analytics migration", "BEGIN IMMEDIATE;") != 0) return -1;
    if (sqlite3_prepare_v2(db, select_sql, -1, &select_statement, NULL) != SQLITE_OK ||
        sqlite3_prepare_v2(db, update_sql, -1, &update_statement, NULL) != SQLITE_OK) {
        log_error("Could not prepare analytics migration: %s", sqlite3_errmsg(db));
        sqlite3_finalize(select_statement);
        sqlite3_finalize(update_statement);
        db_exec("rollback analytics migration", "ROLLBACK;");
        return -1;
    }

    int rc;
    while ((rc = sqlite3_step(select_statement)) == SQLITE_ROW) {
        sqlite3_int64 id = sqlite3_column_int64(select_statement, 0);
        const unsigned char *stored_ip = sqlite3_column_text(select_statement, 1);
        char ip_hash[ANALYTICS_HASH_LEN];
        const char *replacement = NULL;
        if (stored_ip && hash_visitor_ip((const char *)stored_ip, ip_hash, sizeof(ip_hash)) == 0) {
            replacement = ip_hash;
        }

        sqlite3_reset(update_statement);
        sqlite3_clear_bindings(update_statement);
        if (replacement) sqlite3_bind_text(update_statement, 1, replacement, -1, SQLITE_TRANSIENT);
        else sqlite3_bind_null(update_statement, 1);
        sqlite3_bind_int64(update_statement, 2, id);
        if (sqlite3_step(update_statement) != SQLITE_DONE) {
            log_error("Could not anonymize an analytics row: %s", sqlite3_errmsg(db));
            sqlite3_finalize(select_statement);
            sqlite3_finalize(update_statement);
            db_exec("rollback analytics migration", "ROLLBACK;");
            return -1;
        }
        migrated++;
    }
    sqlite3_finalize(select_statement);
    sqlite3_finalize(update_statement);
    if (rc != SQLITE_DONE ||
        db_exec("clear stored user agents", "UPDATE visits SET user_agent = NULL WHERE user_agent IS NOT NULL;") != 0 ||
        db_exec("sync clicks_count",
                 "UPDATE links SET clicks_count = (SELECT COUNT(*) FROM visits v WHERE v.slug = links.slug) "
                 "WHERE clicks_count IS NULL OR clicks_count < (SELECT COUNT(*) FROM visits v WHERE v.slug = links.slug);") != 0 ||
        db_exec("commit analytics migration", "COMMIT;") != 0) {
        db_exec("rollback analytics migration", "ROLLBACK;");
        return -1;
    }

    if (migrated > 0) {
        log_message("Anonymized %d stored visitor identifier(s)", migrated);
    }
    if (!analytics_hmac_key || !analytics_hmac_key[0]) {
        log_error("ANALYTICS_HMAC_KEY is not configured; unique visitor counts will be unavailable");
    }
    return 0;
}

int init_db(const char *db_path, const char *analytics_key) {
    if (!db_path || !db_path[0]) return -1;

    int open_flags = SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX;
    if (sqlite3_open_v2(db_path, &db, open_flags, NULL) != SQLITE_OK) {
        log_error("Cannot open database: %s", db ? sqlite3_errmsg(db) : "unknown error");
        close_db();
        return -1;
    }
    sqlite3_extended_result_codes(db, 1);
    sqlite3_busy_timeout(db, 5000);
    sqlite3_db_config(db, SQLITE_DBCONFIG_DEFENSIVE, 1, NULL);
    analytics_hmac_key = analytics_key;

    if (db_exec("enable WAL", "PRAGMA journal_mode=WAL;") != 0 ||
        db_exec("set journal size limit", "PRAGMA journal_size_limit=67108864;") != 0 ||
        db_exec("set synchronous mode", "PRAGMA synchronous=NORMAL;") != 0 ||
        db_exec("enable foreign keys", "PRAGMA foreign_keys=ON;") != 0 ||
        db_exec("disable trusted schema", "PRAGMA trusted_schema=OFF;") != 0 ||
        db_exec("set temp storage", "PRAGMA temp_store=MEMORY;") != 0) {
        close_db();
        return -1;
    }

    static const char links_sql[] =
        "CREATE TABLE IF NOT EXISTS links ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "slug TEXT UNIQUE NOT NULL,"
        "url TEXT NOT NULL,"
        "expires_at DATETIME,"
        "password TEXT,"
        "max_clicks INTEGER DEFAULT 0,"
        "activates_at DATETIME,"
        "is_active INTEGER DEFAULT 1,"
        "title TEXT,"
        "tags TEXT,"
        "mobile_url TEXT,"
        "idempotency_key TEXT,"
        "clicks_count INTEGER DEFAULT 0,"
        "created_at DATETIME DEFAULT CURRENT_TIMESTAMP);";
    static const char visits_sql[] =
        "CREATE TABLE IF NOT EXISTS visits ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "slug TEXT NOT NULL,"
        "ip TEXT,"
        "user_agent TEXT,"
        "device_type TEXT DEFAULT 'unknown',"
        "referrer_domain TEXT DEFAULT 'direct',"
        "timestamp DATETIME DEFAULT CURRENT_TIMESTAMP);";
    static const char tokens_sql[] =
        "CREATE TABLE IF NOT EXISTS api_tokens ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "name TEXT NOT NULL,"
        "token_prefix TEXT NOT NULL,"
        "token_hash TEXT UNIQUE NOT NULL,"
        "created_at DATETIME DEFAULT CURRENT_TIMESTAMP,"
        "expires_at DATETIME,"
        "last_used_at DATETIME,"
        "usage_count INTEGER DEFAULT 0,"
        "is_active INTEGER DEFAULT 1);";
    static const char audit_sql[] =
        "CREATE TABLE IF NOT EXISTS audit_logs ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "event_type TEXT NOT NULL,"
        "actor TEXT NOT NULL,"
        "target TEXT,"
        "ip_hash TEXT,"
        "details TEXT,"
        "created_at DATETIME DEFAULT CURRENT_TIMESTAMP);";
    static const char blacklist_sql[] =
        "CREATE TABLE IF NOT EXISTS domain_blacklist ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "pattern TEXT UNIQUE NOT NULL,"
        "reason TEXT DEFAULT '',"
        "created_at DATETIME DEFAULT CURRENT_TIMESTAMP);";

    if (db_exec("create links table", links_sql) != 0 ||
        ensure_table_column("links", "expires_at", "DATETIME") != 0 ||
        ensure_table_column("links", "password", "TEXT") != 0 ||
        ensure_table_column("links", "max_clicks", "INTEGER DEFAULT 0") != 0 ||
        ensure_table_column("links", "activates_at", "DATETIME") != 0 ||
        ensure_table_column("links", "is_active", "INTEGER DEFAULT 1") != 0 ||
        ensure_table_column("links", "title", "TEXT") != 0 ||
        ensure_table_column("links", "tags", "TEXT") != 0 ||
        ensure_table_column("links", "mobile_url", "TEXT") != 0 ||
        ensure_table_column("links", "idempotency_key", "TEXT") != 0 ||
        ensure_table_column("links", "alt_url", "TEXT") != 0 ||
        ensure_table_column("links", "alt_weight", "INTEGER DEFAULT 0") != 0 ||
        ensure_table_column("links", "redirect_code", "INTEGER DEFAULT 302") != 0 ||
        ensure_table_column("links", "geo_country", "TEXT") != 0 ||
        ensure_table_column("links", "geo_url", "TEXT") != 0 ||
        ensure_table_column("links", "interstitial", "INTEGER DEFAULT 0") != 0 ||
        ensure_table_column("links", "forward_query", "INTEGER DEFAULT 1") != 0 ||
        ensure_table_column("links", "time_start_hour", "INTEGER DEFAULT -1") != 0 ||
        ensure_table_column("links", "time_end_hour", "INTEGER DEFAULT -1") != 0 ||
        ensure_table_column("links", "time_url", "TEXT") != 0 ||
        ensure_table_column("links", "clicks_count", "INTEGER DEFAULT 0") != 0 ||
        ensure_table_column("links", "stats_private", "INTEGER DEFAULT 0") != 0 ||
        ensure_table_column("links", "manage_hash", "TEXT") != 0 ||
        ensure_table_column("links", "created_by", "TEXT") != 0 ||
        ensure_table_column("links", "locked", "INTEGER DEFAULT 0") != 0 ||
        extras_init() != 0 ||
        db_exec("create visits table", visits_sql) != 0 ||
        ensure_table_column("visits", "device_type", "TEXT DEFAULT 'unknown'") != 0 ||
        ensure_table_column("visits", "referrer_domain", "TEXT DEFAULT 'direct'") != 0 ||
        ensure_table_column("visits", "country_code", "TEXT DEFAULT 'XX'") != 0 ||
        // Older releases kept raw client addresses here; limits now live in memory only.
        db_exec("drop persisted rate limits", "DROP TABLE IF EXISTS rate_limit;") != 0 ||
        db_exec("create api tokens table", tokens_sql) != 0 ||
        db_exec("create audit logs table", audit_sql) != 0 ||
        db_exec("create domain blacklist table", blacklist_sql) != 0 ||
        db_exec("create visits index", "CREATE INDEX IF NOT EXISTS idx_visits_slug ON visits(slug);") != 0 ||
        db_exec("create visits ts index", "CREATE INDEX IF NOT EXISTS idx_visits_slug_ts ON visits(slug, timestamp);") != 0 ||
        db_exec("create expiration index", "CREATE INDEX IF NOT EXISTS idx_links_expires_at ON links(expires_at);") != 0 ||
        db_exec("create idempotency index", "CREATE INDEX IF NOT EXISTS idx_links_idemp ON links(idempotency_key);") != 0 ||
        db_exec("create audit ts index", "CREATE INDEX IF NOT EXISTS idx_audit_created_at ON audit_logs(created_at DESC);") != 0 ||
        db_exec("create blacklist pattern index", "CREATE INDEX IF NOT EXISTS idx_domain_blacklist_pattern ON domain_blacklist(pattern);") != 0 ||
        migrate_plaintext_passwords() != 0 ||
        anonymize_existing_visits() != 0) {
        close_db();
        return -1;
    }
    return 0;
}

int insert_link_ex(const char *slug, const char *url, const struct link_options *opts) {
    if (!slug || !url) return -1;

    int ttl_hours = opts ? opts->ttl_hours : 0;
    int max_clicks = opts ? opts->max_clicks : 0;
    int activates_in_hours = opts ? opts->activates_in_hours : 0;
    const char *password = opts ? opts->password : NULL;
    const char *title = (opts && opts->title && opts->title[0]) ? opts->title : NULL;
    const char *tags = (opts && opts->tags && opts->tags[0]) ? opts->tags : NULL;
    const char *mobile_url = (opts && opts->mobile_url && opts->mobile_url[0]) ? opts->mobile_url : NULL;
    const char *idemp_key = (opts && opts->idempotency_key && opts->idempotency_key[0]) ? opts->idempotency_key : NULL;
    const char *alt_url = (opts && opts->alt_url && opts->alt_url[0]) ? opts->alt_url : NULL;
    int alt_weight = (opts && alt_url && opts->alt_weight > 0 && opts->alt_weight < 100) ? opts->alt_weight : 0;
    int redirect_code = (opts && (opts->redirect_code == 301 || opts->redirect_code == 302 ||
                                  opts->redirect_code == 307 || opts->redirect_code == 308))
                        ? opts->redirect_code : 302;
    char clean_geo[4] = {0};
    const char *geo_url = (opts && opts->geo_url && opts->geo_url[0]) ? opts->geo_url : NULL;
    if (opts && opts->geo_country && opts->geo_country[0] && geo_url) {
        sanitize_country_code(opts->geo_country, clean_geo, sizeof(clean_geo));
        if (strcmp(clean_geo, "XX") == 0) clean_geo[0] = '\0';
    }
    int interstitial = (opts && opts->interstitial) ? 1 : 0;
    int forward_query = (opts && opts->forward_query == 0) ? 0 : 1;
    const char *time_url = (opts && opts->time_url && opts->time_url[0]) ? opts->time_url : NULL;
    int time_start = -1;
    int time_end = -1;
    if (time_url && opts->time_start_hour >= 0 && opts->time_start_hour <= 23 &&
        opts->time_end_hour >= 0 && opts->time_end_hour <= 23 &&
        opts->time_start_hour != opts->time_end_hour) {
        time_start = opts->time_start_hour;
        time_end = opts->time_end_hour;
    } else {
        time_url = NULL;
    }

    if (ttl_hours < 0 || max_clicks < 0 || activates_in_hours < 0) return -1;

    static const char sql[] =
        "INSERT INTO links (slug, url, expires_at, activates_at, password, max_clicks, title, tags, mobile_url, idempotency_key, alt_url, alt_weight, redirect_code, geo_country, geo_url, interstitial, forward_query, time_start_hour, time_end_hour, time_url, stats_private, manage_hash, created_by, is_active, clicks_count) "
        "VALUES (?, ?, "
        "CASE WHEN ? > 0 THEN datetime('now', '+' || ? || ' hours') ELSE NULL END, "
        "CASE WHEN ? > 0 THEN datetime('now', '+' || ? || ' hours') ELSE NULL END, "
        "?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, 0);";

    // Key derivation is deliberately slow; finish it before taking the database guard.
    char password_hash[128];
    const char *stored_password = NULL;
    if (password && password[0] != '\0') {
        if (hash_password(password, password_hash, sizeof(password_hash)) != 0) return -1;
        stored_password = password_hash;
    }

    DB_GUARD();
    sqlite3_stmt *statement = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &statement, NULL) != SQLITE_OK) {
        OPENSSL_cleanse(password_hash, sizeof(password_hash));
        return -1;
    }

    sqlite3_bind_text(statement, 1, slug, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(statement, 2, url, -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(statement, 3, ttl_hours);
    sqlite3_bind_int(statement, 4, ttl_hours);
    sqlite3_bind_int(statement, 5, activates_in_hours);
    sqlite3_bind_int(statement, 6, activates_in_hours);
    if (stored_password) sqlite3_bind_text(statement, 7, stored_password, -1, SQLITE_TRANSIENT);
    else sqlite3_bind_null(statement, 7);
    sqlite3_bind_int(statement, 8, max_clicks);
    if (title) sqlite3_bind_text(statement, 9, title, -1, SQLITE_TRANSIENT);
    else sqlite3_bind_null(statement, 9);
    if (tags) sqlite3_bind_text(statement, 10, tags, -1, SQLITE_TRANSIENT);
    else sqlite3_bind_null(statement, 10);
    if (mobile_url) sqlite3_bind_text(statement, 11, mobile_url, -1, SQLITE_TRANSIENT);
    else sqlite3_bind_null(statement, 11);
    if (idemp_key) sqlite3_bind_text(statement, 12, idemp_key, -1, SQLITE_TRANSIENT);
    else sqlite3_bind_null(statement, 12);
    if (alt_url && alt_weight > 0) sqlite3_bind_text(statement, 13, alt_url, -1, SQLITE_TRANSIENT);
    else sqlite3_bind_null(statement, 13);
    sqlite3_bind_int(statement, 14, alt_weight);
    sqlite3_bind_int(statement, 15, redirect_code);
    if (clean_geo[0] && geo_url) {
        sqlite3_bind_text(statement, 16, clean_geo, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(statement, 17, geo_url, -1, SQLITE_TRANSIENT);
    } else {
        sqlite3_bind_null(statement, 16);
        sqlite3_bind_null(statement, 17);
    }
    sqlite3_bind_int(statement, 18, interstitial);
    sqlite3_bind_int(statement, 19, forward_query);
    sqlite3_bind_int(statement, 20, time_start);
    sqlite3_bind_int(statement, 21, time_end);
    bind_optional_text(statement, 22, time_url);
    sqlite3_bind_int(statement, 23, opts && opts->stats_private ? 1 : 0);
    bind_optional_text(statement, 24, opts ? opts->manage_hash : NULL);
    bind_optional_text(statement, 25, opts ? opts->created_by : NULL);

    int rc = sqlite3_step(statement);
    OPENSSL_cleanse(password_hash, sizeof(password_hash));
    sqlite3_finalize(statement);
    return rc == SQLITE_DONE ? 0 : -1;
}

int find_slug_by_idempotency_key(const char *idempotency_key, char *slug_out, size_t slug_out_len) {
    DB_GUARD();
    if (!idempotency_key || !idempotency_key[0] || !slug_out || slug_out_len == 0) return -1;

    static const char sql[] =
        "SELECT slug FROM links WHERE idempotency_key = ? "
        "AND created_at >= datetime('now', '-24 hours') LIMIT 1;";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK) return -1;
    sqlite3_bind_text(stmt, 1, idempotency_key, -1, SQLITE_TRANSIENT);

    int found = -1;
    if (sqlite3_step(stmt) == SQLITE_ROW) {
        const unsigned char *s = sqlite3_column_text(stmt, 0);
        if (s && strlen((const char *)s) < slug_out_len) {
            snprintf(slug_out, slug_out_len, "%s", (const char *)s);
            found = 0;
        }
    }
    sqlite3_finalize(stmt);
    return found;
}

int insert_link(const char *slug, const char *url, int ttl_hours, const char *password) {
    struct link_options opts;
    memset(&opts, 0, sizeof(opts));
    opts.ttl_hours = ttl_hours;
    opts.password = password;
    return insert_link_ex(slug, url, &opts);
}

int update_link_ex(const char *slug, const struct link_update *update) {
    if (!slug || !update) return -1;

    char password_hash[128];
    password_hash[0] = '\0';
    if (update->set_password && update->password && update->password[0] &&
        hash_password(update->password, password_hash, sizeof(password_hash)) != 0) {
        return -1;
    }

    // Each optional column is written only when its flag is set, so callers that do not
    // know about a field can never erase it.
    static const char sql[] =
        "UPDATE links SET "
        "url = COALESCE(?1, url), "
        "title = CASE WHEN ?2 THEN ?3 ELSE title END, "
        "tags = CASE WHEN ?4 THEN ?5 ELSE tags END, "
        "expires_at = CASE WHEN ?6 < 0 THEN expires_at WHEN ?6 = 0 THEN NULL "
        "ELSE datetime('now', '+' || ?6 || ' hours') END, "
        "max_clicks = CASE WHEN ?7 < 0 THEN max_clicks ELSE ?7 END, "
        "is_active = CASE WHEN ?8 < 0 THEN is_active ELSE ?8 END, "
        "password = CASE WHEN ?9 THEN ?10 ELSE password END, "
        "mobile_url = CASE WHEN ?11 THEN ?12 ELSE mobile_url END, "
        "alt_url = CASE WHEN ?13 THEN ?14 ELSE alt_url END, "
        "alt_weight = CASE WHEN ?13 THEN ?15 ELSE alt_weight END, "
        "geo_url = CASE WHEN ?16 THEN ?17 ELSE geo_url END, "
        "geo_country = CASE WHEN ?16 THEN ?18 ELSE geo_country END, "
        "interstitial = CASE WHEN ?19 < 0 THEN interstitial ELSE ?19 END, "
        "stats_private = CASE WHEN ?20 < 0 THEN stats_private ELSE ?20 END, "
        "locked = CASE WHEN ?22 < 0 THEN locked ELSE ?22 END "
        "WHERE slug = ?21;";

    DB_GUARD();
    sqlite3_stmt *statement = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &statement, NULL) != SQLITE_OK) {
        OPENSSL_cleanse(password_hash, sizeof(password_hash));
        return -1;
    }
    bind_optional_text(statement, 1, update->url);
    sqlite3_bind_int(statement, 2, update->set_title);
    bind_optional_text(statement, 3, update->title);
    sqlite3_bind_int(statement, 4, update->set_tags);
    bind_optional_text(statement, 5, update->tags);
    sqlite3_bind_int(statement, 6, update->ttl_hours);
    sqlite3_bind_int(statement, 7, update->max_clicks);
    sqlite3_bind_int(statement, 8, update->is_active);
    sqlite3_bind_int(statement, 9, update->set_password);
    bind_optional_text(statement, 10, password_hash);
    sqlite3_bind_int(statement, 11, update->set_mobile_url);
    bind_optional_text(statement, 12, update->mobile_url);
    sqlite3_bind_int(statement, 13, update->set_alt);
    bind_optional_text(statement, 14, update->alt_url);
    sqlite3_bind_int(statement, 15, update->alt_url ? update->alt_weight : 0);
    sqlite3_bind_int(statement, 16, update->set_geo);
    bind_optional_text(statement, 17, update->geo_url);
    bind_optional_text(statement, 18, update->geo_url ? update->geo_country : NULL);
    sqlite3_bind_int(statement, 19, update->interstitial);
    sqlite3_bind_int(statement, 20, update->stats_private);
    sqlite3_bind_text(statement, 21, slug, -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(statement, 22, update->locked);

    int rc = sqlite3_step(statement);
    int changes = sqlite3_changes(db);
    OPENSSL_cleanse(password_hash, sizeof(password_hash));
    sqlite3_finalize(statement);
    return (rc == SQLITE_DONE && changes == 1) ? 0 : -1;
}

int update_link(const char *slug, const char *new_url, const char *title,
                const char *tags, int ttl_hours, int max_clicks,
                int is_active, const char *new_password) {
    if (!new_url || max_clicks < 0) return -1;
    struct link_update update = {
        .url = new_url, .set_title = 1, .title = title, .set_tags = 1, .tags = tags,
        .ttl_hours = ttl_hours, .max_clicks = max_clicks, .is_active = is_active ? 1 : 0,
        .set_password = new_password != NULL, .password = new_password,
        .interstitial = -1, .stats_private = -1, .locked = is_active ? 0 : 1
    };
    return update_link_ex(slug, &update);
}

static int copy_column_text(sqlite3_stmt *statement, int column, char *output, size_t output_len) {
    if (!output || output_len == 0) return -1;
    const unsigned char *value = sqlite3_column_text(statement, column);
    int bytes = sqlite3_column_bytes(statement, column);
    if (!value || bytes < 0 || (size_t)bytes >= output_len) return -1;
    memcpy(output, value, (size_t)bytes);
    output[bytes] = '\0';
    return 0;
}

int get_link_for_visitor(const char *slug, const char *device_type,
                         const char *country_code, char *url_out, size_t url_out_len,
                         int *requires_password, int *redirect_code_out) {
    DB_GUARD();
    if (!slug || !url_out || url_out_len == 0 || !requires_password) return -1;
    *requires_password = 0;
    if (redirect_code_out) *redirect_code_out = 302;

    char clean_country[4];
    sanitize_country_code(country_code, clean_country, sizeof(clean_country));

    static const char sql[] =
        "SELECT url, password, "
        "expires_at IS NOT NULL AND datetime('now') > expires_at, "
        "activates_at IS NOT NULL AND datetime('now') < activates_at, "
        "COALESCE(is_active, 1), "
        "COALESCE(max_clicks, 0), "
        "COALESCE(clicks_count, 0), "
        "mobile_url, "
        "alt_url, "
        "COALESCE(alt_weight, 0), "
        "COALESCE(redirect_code, 302), "
        "geo_country, "
        "geo_url, "
        "COALESCE(time_start_hour, -1), "
        "COALESCE(time_end_hour, -1), "
        "time_url "
        "FROM links WHERE slug = ?;";
    sqlite3_stmt *statement = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &statement, NULL) != SQLITE_OK) return -1;
    sqlite3_bind_text(statement, 1, slug, -1, SQLITE_TRANSIENT);

    int result = -1;
    if (sqlite3_step(statement) == SQLITE_ROW) {
        int is_expired = sqlite3_column_int(statement, 2);
        int is_scheduled = sqlite3_column_int(statement, 3);
        int is_active = sqlite3_column_int(statement, 4);
        int max_clicks = sqlite3_column_int(statement, 5);
        int clicks_count = sqlite3_column_int(statement, 6);
        int redir_code = sqlite3_column_int(statement, 10);
        if (redirect_code_out && (redir_code == 301 || redir_code == 302 ||
                                  redir_code == 307 || redir_code == 308)) {
            *redirect_code_out = redir_code;
        }

        if (!is_active) {
            result = -6;
        } else if (is_scheduled) {
            result = -5;
        } else if (is_expired) {
            result = -2;
        } else if (max_clicks > 0 && clicks_count >= max_clicks) {
            result = -3;
        } else {
            const unsigned char *password = sqlite3_column_text(statement, 1);
            if (password && password[0] != '\0') {
                *requires_password = 1;
                result = 0;
            } else {
                const unsigned char *mob = sqlite3_column_text(statement, 7);
                const unsigned char *alt = sqlite3_column_text(statement, 8);
                int alt_weight = sqlite3_column_int(statement, 9);
                const unsigned char *geo_c = sqlite3_column_text(statement, 11);
                const unsigned char *geo_u = sqlite3_column_text(statement, 12);
                int time_start = sqlite3_column_int(statement, 13);
                int time_end = sqlite3_column_int(statement, 14);
                const unsigned char *time_u = sqlite3_column_text(statement, 15);

                time_t now_ts = time(NULL);
                struct tm utc_tm;
                int utc_hour = -1;
                if (gmtime_r(&now_ts, &utc_tm) != NULL) {
                    utc_hour = utc_tm.tm_hour;
                }

                if (strcmp(clean_country, "XX") != 0 && geo_c && geo_c[0] != '\0' &&
                    geo_u && geo_u[0] != '\0' &&
                    strcasecmp((const char *)geo_c, clean_country) == 0) {
                    result = copy_column_text(statement, 12, url_out, url_out_len);
                } else if (time_u && time_u[0] != '\0' &&
                           is_hour_in_time_window(utc_hour, time_start, time_end)) {
                    result = copy_column_text(statement, 15, url_out, url_out_len);
                } else if (device_type && strcmp(device_type, "mobile") == 0 && mob && mob[0] != '\0') {
                    result = copy_column_text(statement, 7, url_out, url_out_len);
                } else if (alt && alt[0] != '\0' && alt_weight > 0 && alt_weight < 100) {
                    unsigned char rnd = 0;
                    int pick_alt = 0;
                    for (int attempt = 0; attempt < 8; attempt++) {
                        if (RAND_bytes(&rnd, 1) == 1 && rnd < 200U) {
                            pick_alt = ((int)(rnd % 100U) < alt_weight);
                            break;
                        }
                    }
                    result = copy_column_text(statement, pick_alt ? 8 : 0, url_out, url_out_len);
                } else {
                    result = copy_column_text(statement, 0, url_out, url_out_len);
                }
            }
        }
    }
    sqlite3_finalize(statement);
    return result;
}

int get_link_for_device_ex(const char *slug, const char *device_type,
                           char *url_out, size_t url_out_len, int *requires_password,
                           int *redirect_code_out) {
    return get_link_for_visitor(slug, device_type, NULL, url_out, url_out_len,
                                requires_password, redirect_code_out);
}

int get_link_for_device(const char *slug, const char *device_type,
                        char *url_out, size_t url_out_len, int *requires_password) {
    return get_link_for_device_ex(slug, device_type, url_out, url_out_len, requires_password, NULL);
}

int get_link(const char *slug, char *url_out, size_t url_out_len, int *requires_password) {
    return get_link_for_device(slug, "desktop", url_out, url_out_len, requires_password);
}

static void opportunistic_password_rehash(const char *slug, const char *previous_hash,
                                          const char *password) {
    if (!password_needs_rehash(previous_hash)) return;

    char replacement_hash[128];
    if (hash_password(password, replacement_hash, sizeof(replacement_hash)) != 0) {
        log_error("Could not upgrade legacy password hash for %s", slug);
        return;
    }

    DB_GUARD();
    static const char sql[] = "UPDATE links SET password = ? WHERE slug = ? AND password = ?;";
    sqlite3_stmt *statement = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &statement, NULL) != SQLITE_OK) {
        OPENSSL_cleanse(replacement_hash, sizeof(replacement_hash));
        log_error("Could not prepare password hash upgrade for %s", slug);
        return;
    }
    sqlite3_bind_text(statement, 1, replacement_hash, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(statement, 2, slug, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(statement, 3, previous_hash, -1, SQLITE_TRANSIENT);
    if (sqlite3_step(statement) != SQLITE_DONE) {
        log_error("Could not upgrade password hash for %s", slug);
    }
    OPENSSL_cleanse(replacement_hash, sizeof(replacement_hash));
    sqlite3_finalize(statement);
}

static int load_protected_link(const char *slug, char *hash_out, size_t hash_out_len,
                               char *url_out, size_t url_out_len) {
    DB_GUARD();
    static const char sql[] =
        "SELECT url, password, "
        "expires_at IS NOT NULL AND datetime('now') > expires_at, "
        "activates_at IS NOT NULL AND datetime('now') < activates_at, "
        "COALESCE(is_active, 1), "
        "COALESCE(max_clicks, 0), "
        "COALESCE(clicks_count, 0) "
        "FROM links WHERE slug = ?;";
    sqlite3_stmt *statement = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &statement, NULL) != SQLITE_OK) return -1;
    sqlite3_bind_text(statement, 1, slug, -1, SQLITE_TRANSIENT);

    int result = -1;
    if (sqlite3_step(statement) == SQLITE_ROW) {
        int max_clicks = sqlite3_column_int(statement, 5);
        if (!sqlite3_column_int(statement, 4)) result = -6;
        else if (sqlite3_column_int(statement, 3)) result = -5;
        else if (sqlite3_column_int(statement, 2)) result = -2;
        else if (max_clicks > 0 && sqlite3_column_int(statement, 6) >= max_clicks) result = -3;
        else if (sqlite3_column_bytes(statement, 1) == 0) result = -4;
        else if (copy_column_text(statement, 1, hash_out, hash_out_len) == 0 &&
                 copy_column_text(statement, 0, url_out, url_out_len) == 0) result = 0;
    }
    sqlite3_finalize(statement);
    return result;
}

int get_link_with_password(const char *slug, const char *password_in,
                           char *url_out, size_t url_out_len) {
    if (!slug || !password_in || !url_out || url_out_len == 0) return -1;

    char stored_hash[128];
    stored_hash[0] = '\0';
    int result = load_protected_link(slug, stored_hash, sizeof(stored_hash), url_out, url_out_len);
    if (result == 0 && !verify_password(password_in, stored_hash)) result = -4;
    if (result == 0) opportunistic_password_rehash(slug, stored_hash, password_in);
    else url_out[0] = '\0';
    OPENSSL_cleanse(stored_hash, sizeof(stored_hash));
    return result;
}

int record_visit_geo(const char *slug, const char *ip,
                     const char *device_type, const char *referrer_domain,
                     const char *country_code) {
    if (!slug || !slug[0]) return -1;

    char ip_hash[ANALYTICS_HASH_LEN];
    const char *stored_ip = NULL;
    if (hash_visitor_ip(ip, ip_hash, sizeof(ip_hash)) == 0) stored_ip = ip_hash;

    const char *dev = (device_type && device_type[0]) ? device_type : "unknown";
    const char *ref = (referrer_domain && referrer_domain[0]) ? referrer_domain : "direct";
    char safe_cc[4];
    sanitize_country_code(country_code, safe_cc, sizeof(safe_cc));

    DB_GUARD();
    if (db_exec("begin visit", "BEGIN IMMEDIATE;") != 0) return -1;

    // The limit is enforced by the UPDATE itself, so two visitors can never both
    // consume the last click of a limited link.
    static const char claim_sql[] =
        "UPDATE links SET clicks_count = COALESCE(clicks_count, 0) + 1 WHERE slug = ? "
        "AND (COALESCE(max_clicks, 0) = 0 OR COALESCE(clicks_count, 0) < max_clicks);";
    static const char insert_visit_sql[] =
        "INSERT INTO visits (slug, ip, device_type, referrer_domain, country_code) VALUES (?, ?, ?, ?, ?);";

    int result = -1;
    sqlite3_stmt *claim_stmt = NULL;
    sqlite3_stmt *visit_stmt = NULL;
    if (sqlite3_prepare_v2(db, claim_sql, -1, &claim_stmt, NULL) == SQLITE_OK &&
        sqlite3_prepare_v2(db, insert_visit_sql, -1, &visit_stmt, NULL) == SQLITE_OK) {
        sqlite3_bind_text(claim_stmt, 1, slug, -1, SQLITE_TRANSIENT);
        if (sqlite3_step(claim_stmt) == SQLITE_DONE) {
            if (sqlite3_changes(db) != 1) {
                result = -3;
            } else {
                sqlite3_bind_text(visit_stmt, 1, slug, -1, SQLITE_TRANSIENT);
                if (stored_ip) sqlite3_bind_text(visit_stmt, 2, stored_ip, -1, SQLITE_TRANSIENT);
                else sqlite3_bind_null(visit_stmt, 2);
                sqlite3_bind_text(visit_stmt, 3, dev, -1, SQLITE_TRANSIENT);
                sqlite3_bind_text(visit_stmt, 4, ref, -1, SQLITE_TRANSIENT);
                sqlite3_bind_text(visit_stmt, 5, safe_cc, -1, SQLITE_TRANSIENT);
                if (sqlite3_step(visit_stmt) == SQLITE_DONE) result = 0;
            }
        }
    }
    sqlite3_finalize(claim_stmt);
    sqlite3_finalize(visit_stmt);
    if (result == 0 && db_exec("commit visit", "COMMIT;") == 0) return 0;
    db_exec("rollback visit", "ROLLBACK;");
    return result == 0 ? -1 : result;
}

int is_click_limited_link(const char *slug) {
    if (!slug || !slug[0]) return 1;
    DB_GUARD();
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db, "SELECT COALESCE(max_clicks, 0) FROM links WHERE slug = ?;",
                           -1, &stmt, NULL) != SQLITE_OK) return 1;
    sqlite3_bind_text(stmt, 1, slug, -1, SQLITE_TRANSIENT);
    int limited = sqlite3_step(stmt) == SQLITE_ROW ? sqlite3_column_int(stmt, 0) > 0 : 1;
    sqlite3_finalize(stmt);
    return limited;
}

int record_visit_ex(const char *slug, const char *ip,
                    const char *device_type, const char *referrer_domain) {
    return record_visit_geo(slug, ip, device_type, referrer_domain, "XX");
}

int record_visit(const char *slug, const char *ip) {
    return record_visit_ex(slug, ip, "unknown", "direct");
}

int get_stats(const char *slug, int *total_visits, int *unique_visits) {
    DB_GUARD();
    if (!slug || !total_visits || !unique_visits) return -1;
    *total_visits = 0;
    *unique_visits = 0;

    static const char sql[] =
        "SELECT COALESCE((SELECT clicks_count FROM links WHERE slug = ?), 0), "
        "COUNT(*), COUNT(DISTINCT ip) FROM visits WHERE slug = ?;";
    sqlite3_stmt *statement = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &statement, NULL) != SQLITE_OK) return -1;
    sqlite3_bind_text(statement, 1, slug, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(statement, 2, slug, -1, SQLITE_TRANSIENT);
    int result = -1;
    if (sqlite3_step(statement) == SQLITE_ROW) {
        sqlite3_int64 link_clicks = sqlite3_column_int64(statement, 0);
        sqlite3_int64 visit_rows = sqlite3_column_int64(statement, 1);
        sqlite3_int64 unique = sqlite3_column_int64(statement, 2);
        sqlite3_int64 total = link_clicks > visit_rows ? link_clicks : visit_rows;
        *total_visits = total > INT_MAX ? INT_MAX : (int)total;
        *unique_visits = unique > INT_MAX ? INT_MAX : (int)unique;
        result = 0;
    }
    sqlite3_finalize(statement);
    return result;
}

#define STATS_RANGE "AND (?2 = 0 OR timestamp >= datetime('now', '-' || ?2 || ' days')) "

char *get_detailed_stats_json(const char *slug, int days) {
    DB_GUARD();
    if (!slug || !slug[0]) return NULL;

    static const char meta_sql[] =
        "SELECT slug, url, created_at, expires_at, activates_at, "
        "COALESCE(is_active, 1), COALESCE(max_clicks, 0), COALESCE(clicks_count, 0), "
        "(password IS NOT NULL AND password != ''), title, tags, "
        "expires_at IS NOT NULL AND datetime('now') > expires_at, "
        "activates_at IS NOT NULL AND datetime('now') < activates_at "
        "FROM links WHERE slug = ?;";

    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db, meta_sql, -1, &stmt, NULL) != SQLITE_OK) return NULL;
    sqlite3_bind_text(stmt, 1, slug, -1, SQLITE_TRANSIENT);

    if (sqlite3_step(stmt) != SQLITE_ROW) {
        sqlite3_finalize(stmt);
        return NULL;
    }

    int is_active = sqlite3_column_int(stmt, 5);
    int max_clicks = sqlite3_column_int(stmt, 6);
    int clicks_count = sqlite3_column_int(stmt, 7);
    int has_password = sqlite3_column_int(stmt, 8);
    int is_expired = sqlite3_column_int(stmt, 11);
    int is_scheduled = sqlite3_column_int(stmt, 12);

    const char *status = "active";
    if (!is_active) status = "disabled";
    else if (is_expired) status = "expired";
    else if (is_scheduled) status = "scheduled";
    else if (max_clicks > 0 && clicks_count >= max_clicks) status = "limit_reached";

    cJSON *root = cJSON_CreateObject();
    if (!root) {
        sqlite3_finalize(stmt);
        return NULL;
    }

    const char *created_at = (const char *)sqlite3_column_text(stmt, 2);
    const char *expires_at = (const char *)sqlite3_column_text(stmt, 3);
    const char *activates_at = (const char *)sqlite3_column_text(stmt, 4);
    const char *title = (const char *)sqlite3_column_text(stmt, 9);
    const char *url = (const char *)sqlite3_column_text(stmt, 1);

    cJSON_AddStringToObject(root, "slug", slug);
    cJSON_AddStringToObject(root, "status", status);
    cJSON_AddStringToObject(root, "created_at", created_at ? created_at : "");
    if (expires_at) cJSON_AddStringToObject(root, "expires_at", expires_at);
    else cJSON_AddNullToObject(root, "expires_at");
    if (activates_at) cJSON_AddStringToObject(root, "activates_at", activates_at);
    else cJSON_AddNullToObject(root, "activates_at");
    if (title && !has_password) cJSON_AddStringToObject(root, "title", title);
    else cJSON_AddNullToObject(root, "title");
    cJSON_AddBoolToObject(root, "has_password", has_password);
    cJSON_AddBoolToObject(root, "is_active", is_active);
    cJSON_AddNumberToObject(root, "max_clicks", max_clicks);

    if (!has_password && url) {
        char domain[256];
        classify_referrer(url, NULL, domain, sizeof(domain));
        cJSON_AddStringToObject(root, "target_domain", domain);
    } else {
        cJSON_AddNullToObject(root, "target_domain");
    }
    sqlite3_finalize(stmt);

    int total_visits = 0;
    int unique_visits = 0;
    (void)get_stats(slug, &total_visits, &unique_visits);
    cJSON_AddNumberToObject(root, "total_visits", total_visits);
    cJSON_AddNumberToObject(root, "unique_visitors", unique_visits);
    if (max_clicks > 0) {
        int remaining = max_clicks > total_visits ? (max_clicks - total_visits) : 0;
        cJSON_AddNumberToObject(root, "remaining_clicks", remaining);
    } else {
        cJSON_AddNullToObject(root, "remaining_clicks");
    }

    // Daily visits. Without an explicit range this covers 14 days and the breakdowns
    // below cover everything still retained; with one, all sections use that range.
    cJSON *daily = cJSON_CreateArray();
    static const char daily_sql[] =
        "SELECT substr(timestamp, 1, 10) AS day, COUNT(*), COUNT(DISTINCT ip) "
        "FROM visits WHERE slug = ? AND timestamp >= datetime('now', '-' || ? || ' days') "
        "GROUP BY day ORDER BY day ASC;";
    if (daily && sqlite3_prepare_v2(db, daily_sql, -1, &stmt, NULL) == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, slug, -1, SQLITE_TRANSIENT);
        sqlite3_bind_int(stmt, 2, days > 0 ? days : 14);
        while (sqlite3_step(stmt) == SQLITE_ROW) {
            const char *day = (const char *)sqlite3_column_text(stmt, 0);
            int d_visits = sqlite3_column_int(stmt, 1);
            int d_unique = sqlite3_column_int(stmt, 2);
            cJSON *d_obj = cJSON_CreateObject();
            if (d_obj && day) {
                cJSON_AddStringToObject(d_obj, "day", day);
                cJSON_AddNumberToObject(d_obj, "visits", d_visits);
                cJSON_AddNumberToObject(d_obj, "unique", d_unique);
                cJSON_AddItemToArray(daily, d_obj);
            } else {
                cJSON_Delete(d_obj);
            }
        }
        sqlite3_finalize(stmt);
    }
    cJSON_AddItemToObject(root, "daily", daily ? daily : cJSON_CreateArray());

    // Device breakdown
    cJSON *devices = cJSON_CreateObject();
    static const char dev_sql[] =
        "SELECT COALESCE(device_type, 'unknown'), COUNT(*) FROM visits WHERE slug = ?1 " STATS_RANGE "GROUP BY device_type;";
    if (devices && sqlite3_prepare_v2(db, dev_sql, -1, &stmt, NULL) == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, slug, -1, SQLITE_TRANSIENT);
        sqlite3_bind_int(stmt, 2, days);
        while (sqlite3_step(stmt) == SQLITE_ROW) {
            const char *dtype = (const char *)sqlite3_column_text(stmt, 0);
            int count = sqlite3_column_int(stmt, 1);
            if (dtype) cJSON_AddNumberToObject(devices, dtype, count);
        }
        sqlite3_finalize(stmt);
    }
    cJSON_AddItemToObject(root, "devices", devices ? devices : cJSON_CreateObject());

    // Top referrer domains
    cJSON *referrers = cJSON_CreateArray();
    static const char ref_sql[] =
        "SELECT COALESCE(referrer_domain, 'direct') AS ref, COUNT(*) AS cnt "
        "FROM visits WHERE slug = ?1 " STATS_RANGE "GROUP BY ref ORDER BY cnt DESC LIMIT 8;";
    if (referrers && sqlite3_prepare_v2(db, ref_sql, -1, &stmt, NULL) == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, slug, -1, SQLITE_TRANSIENT);
        sqlite3_bind_int(stmt, 2, days);
        while (sqlite3_step(stmt) == SQLITE_ROW) {
            const char *ref = (const char *)sqlite3_column_text(stmt, 0);
            int cnt = sqlite3_column_int(stmt, 1);
            cJSON *r_obj = cJSON_CreateObject();
            if (r_obj && ref) {
                cJSON_AddStringToObject(r_obj, "domain", ref);
                cJSON_AddNumberToObject(r_obj, "visits", cnt);
                cJSON_AddItemToArray(referrers, r_obj);
            } else {
                cJSON_Delete(r_obj);
            }
        }
        sqlite3_finalize(stmt);
    }
    cJSON_AddItemToObject(root, "referrers", referrers ? referrers : cJSON_CreateArray());

    // UTC traffic by hour (00..23) and by weekday and hour (Sunday 00 first)
    int hour_counts[24] = {0};
    int week_counts[168] = {0};
    static const char hour_sql[] =
        "SELECT CAST(strftime('%w', timestamp) AS INTEGER) * 24 + CAST(substr(timestamp, 12, 2) AS INTEGER) AS hr, COUNT(*) "
        "FROM visits WHERE slug = ?1 " STATS_RANGE "GROUP BY hr;";
    if (sqlite3_prepare_v2(db, hour_sql, -1, &stmt, NULL) == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, slug, -1, SQLITE_TRANSIENT);
        sqlite3_bind_int(stmt, 2, days);
        while (sqlite3_step(stmt) == SQLITE_ROW) {
            int hr = sqlite3_column_int(stmt, 0);
            int cnt = sqlite3_column_int(stmt, 1);
            if (hr >= 0 && hr < 168) {
                week_counts[hr] = cnt;
                hour_counts[hr % 24] += cnt;
            }
        }
        sqlite3_finalize(stmt);
    }
    cJSON *hourly = cJSON_CreateIntArray(hour_counts, 24);
    cJSON_AddItemToObject(root, "hourly", hourly ? hourly : cJSON_CreateArray());
    cJSON *weekly = cJSON_CreateIntArray(week_counts, 168);
    cJSON_AddItemToObject(root, "weekly", weekly ? weekly : cJSON_CreateArray());
    cJSON_AddNumberToObject(root, "range_days", days);

    // Top country codes (Cloudflare CF-IPCountry / X-Country-Code)
    cJSON *countries = cJSON_CreateArray();
    static const char cc_sql[] =
        "SELECT COALESCE(country_code, 'XX') AS cc, COUNT(*) AS cnt "
        "FROM visits WHERE slug = ?1 " STATS_RANGE "GROUP BY cc ORDER BY cnt DESC LIMIT 8;";
    if (countries && sqlite3_prepare_v2(db, cc_sql, -1, &stmt, NULL) == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, slug, -1, SQLITE_TRANSIENT);
        sqlite3_bind_int(stmt, 2, days);
        while (sqlite3_step(stmt) == SQLITE_ROW) {
            const char *cc = (const char *)sqlite3_column_text(stmt, 0);
            int cnt = sqlite3_column_int(stmt, 1);
            cJSON *c_obj = cJSON_CreateObject();
            if (c_obj && cc) {
                cJSON_AddStringToObject(c_obj, "country", cc);
                cJSON_AddNumberToObject(c_obj, "visits", cnt);
                cJSON_AddItemToArray(countries, c_obj);
            } else {
                cJSON_Delete(c_obj);
            }
        }
        sqlite3_finalize(stmt);
    }
    cJSON_AddItemToObject(root, "countries", countries ? countries : cJSON_CreateArray());

    char *json = cJSON_PrintUnformatted(root);
    cJSON_Delete(root);
    return json;
}

int link_flags(const char *slug) {
    DB_GUARD();
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db, "SELECT (COALESCE(stats_private, 0) != 0) * 1 + (COALESCE(locked, 0) != 0) * 2 "
                               "+ (COALESCE(created_by, '') = 'public') * 4 FROM links WHERE slug = ?;",
                           -1, &stmt, NULL) != SQLITE_OK) return -1;
    sqlite3_bind_text(stmt, 1, slug, -1, SQLITE_TRANSIENT);
    int flags = sqlite3_step(stmt) == SQLITE_ROW ? sqlite3_column_int(stmt, 0) : -1;
    sqlite3_finalize(stmt);
    return flags;
}

int is_interstitial_link(const char *slug) {
    if (!slug || !slug[0]) return 0;
    static const char sql[] = "SELECT COALESCE(interstitial, 0) FROM links WHERE slug = ?;";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK) return 0;
    sqlite3_bind_text(stmt, 1, slug, -1, SQLITE_TRANSIENT);
    int flag = 0;
    if (sqlite3_step(stmt) == SQLITE_ROW) {
        flag = sqlite3_column_int(stmt, 0);
    }
    sqlite3_finalize(stmt);
    return flag ? 1 : 0;
}

int is_forward_query_link(const char *slug) {
    if (!slug || !slug[0]) return 1;
    static const char sql[] = "SELECT COALESCE(forward_query, 1) FROM links WHERE slug = ?;";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK) return 1;
    sqlite3_bind_text(stmt, 1, slug, -1, SQLITE_TRANSIENT);
    int flag = 1;
    if (sqlite3_step(stmt) == SQLITE_ROW) {
        flag = sqlite3_column_int(stmt, 0);
    }
    sqlite3_finalize(stmt);
    return flag ? 1 : 0;
}

char *export_slug_analytics_csv(const char *slug) {
    DB_GUARD();
    if (!slug || !slug[0]) return NULL;

    static const char check_sql[] = "SELECT 1 FROM links WHERE slug = ?;";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db, check_sql, -1, &stmt, NULL) != SQLITE_OK) return NULL;
    sqlite3_bind_text(stmt, 1, slug, -1, SQLITE_TRANSIENT);
    int exists = (sqlite3_step(stmt) == SQLITE_ROW);
    sqlite3_finalize(stmt);
    if (!exists) return NULL;

    size_t cap = 4096U;
    char *csv = malloc(cap);
    if (!csv) return NULL;
    int hdr = snprintf(csv, cap, "category,dimension,visits,unique_visitors\r\n");
    size_t len = (hdr > 0) ? (size_t)hdr : 0;

    static const char daily_sql[] =
        "SELECT date(timestamp), COUNT(*), COUNT(DISTINCT ip) FROM visits "
        "WHERE slug = ? GROUP BY date(timestamp) ORDER BY date(timestamp) DESC LIMIT 90;";
    if (sqlite3_prepare_v2(db, daily_sql, -1, &stmt, NULL) == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, slug, -1, SQLITE_TRANSIENT);
        while (sqlite3_step(stmt) == SQLITE_ROW) {
            const char *day = (const char *)sqlite3_column_text(stmt, 0);
            int v = sqlite3_column_int(stmt, 1);
            int u = sqlite3_column_int(stmt, 2);
            if (!day || len + 128U >= cap) break;
            int n = snprintf(csv + len, cap - len, "daily,%s,%d,%d\r\n", day, v, u);
            if (n > 0) len += (size_t)n;
        }
        sqlite3_finalize(stmt);
    }

    static const char country_sql[] =
        "SELECT COALESCE(country_code, 'XX'), COUNT(*), COUNT(DISTINCT ip) FROM visits "
        "WHERE slug = ? GROUP BY country_code ORDER BY COUNT(*) DESC LIMIT 50;";
    if (sqlite3_prepare_v2(db, country_sql, -1, &stmt, NULL) == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, slug, -1, SQLITE_TRANSIENT);
        while (sqlite3_step(stmt) == SQLITE_ROW) {
            const char *cc = (const char *)sqlite3_column_text(stmt, 0);
            int v = sqlite3_column_int(stmt, 1);
            int u = sqlite3_column_int(stmt, 2);
            if (!cc || len + 128U >= cap) break;
            int n = snprintf(csv + len, cap - len, "country,%s,%d,%d\r\n", cc, v, u);
            if (n > 0) len += (size_t)n;
        }
        sqlite3_finalize(stmt);
    }

    static const char dev_sql[] =
        "SELECT COALESCE(device_type, 'unknown'), COUNT(*), COUNT(DISTINCT ip) FROM visits "
        "WHERE slug = ? GROUP BY device_type ORDER BY COUNT(*) DESC;";
    if (sqlite3_prepare_v2(db, dev_sql, -1, &stmt, NULL) == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, slug, -1, SQLITE_TRANSIENT);
        while (sqlite3_step(stmt) == SQLITE_ROW) {
            const char *dv = (const char *)sqlite3_column_text(stmt, 0);
            int v = sqlite3_column_int(stmt, 1);
            int u = sqlite3_column_int(stmt, 2);
            if (!dv || len + 128U >= cap) break;
            int n = snprintf(csv + len, cap - len, "device,%s,%d,%d\r\n", dv, v, u);
            if (n > 0) len += (size_t)n;
        }
        sqlite3_finalize(stmt);
    }

    return csv;
}

char *get_link_inspect_json(const char *slug) {
    DB_GUARD();
    if (!slug || !slug[0]) return NULL;

    static const char sql[] =
        "SELECT slug, url, created_at, expires_at, activates_at, "
        "COALESCE(is_active, 1), COALESCE(max_clicks, 0), COALESCE(clicks_count, 0), "
        "(password IS NOT NULL AND password != ''), title, tags, "
        "expires_at IS NOT NULL AND datetime('now') > expires_at, "
        "activates_at IS NOT NULL AND datetime('now') < activates_at, "
        "mobile_url, alt_url, COALESCE(alt_weight, 0), "
        "geo_country, geo_url, COALESCE(redirect_code, 302), COALESCE(interstitial, 0), "
        "COALESCE(forward_query, 1), COALESCE(time_start_hour, -1), COALESCE(time_end_hour, -1), time_url, COALESCE(stats_private, 0) "
        "FROM links WHERE slug = ?;";

    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK) return NULL;
    sqlite3_bind_text(stmt, 1, slug, -1, SQLITE_TRANSIENT);

    if (sqlite3_step(stmt) != SQLITE_ROW) {
        sqlite3_finalize(stmt);
        return NULL;
    }

    const char *url = (const char *)sqlite3_column_text(stmt, 1);
    const char *created_at = (const char *)sqlite3_column_text(stmt, 2);
    const char *expires_at = (const char *)sqlite3_column_text(stmt, 3);
    const char *activates_at = (const char *)sqlite3_column_text(stmt, 4);
    int is_active = sqlite3_column_int(stmt, 5);
    int max_clicks = sqlite3_column_int(stmt, 6);
    int clicks_count = sqlite3_column_int(stmt, 7);
    int has_password = sqlite3_column_int(stmt, 8);
    const char *title = (const char *)sqlite3_column_text(stmt, 9);
    int is_expired = sqlite3_column_int(stmt, 11);
    int is_scheduled = sqlite3_column_int(stmt, 12);
    const char *mobile_url = (const char *)sqlite3_column_text(stmt, 13);
    const char *alt_url = (const char *)sqlite3_column_text(stmt, 14);
    int alt_weight = sqlite3_column_int(stmt, 15);
    const char *geo_country = (const char *)sqlite3_column_text(stmt, 16);
    const char *geo_url = (const char *)sqlite3_column_text(stmt, 17);
    int redirect_code = sqlite3_column_int(stmt, 18);
    int interstitial = sqlite3_column_int(stmt, 19);
    int forward_query = sqlite3_column_int(stmt, 20);
    int time_start = sqlite3_column_int(stmt, 21);
    int time_end = sqlite3_column_int(stmt, 22);
    const char *time_url = (const char *)sqlite3_column_text(stmt, 23);

    const char *status = "active";
    if (!is_active) status = "disabled";
    else if (is_expired) status = "expired";
    else if (is_scheduled) status = "scheduled";
    else if (max_clicks > 0 && clicks_count >= max_clicks) status = "limit_reached";

    cJSON *root = cJSON_CreateObject();
    if (!root) {
        sqlite3_finalize(stmt);
        return NULL;
    }

    cJSON_AddStringToObject(root, "slug", slug);
    cJSON_AddStringToObject(root, "status", status);
    cJSON_AddStringToObject(root, "created_at", created_at ? created_at : "");
    if (expires_at) cJSON_AddStringToObject(root, "expires_at", expires_at);
    else cJSON_AddNullToObject(root, "expires_at");
    if (activates_at) cJSON_AddStringToObject(root, "activates_at", activates_at);
    else cJSON_AddNullToObject(root, "activates_at");
    if (title && !has_password) cJSON_AddStringToObject(root, "title", title);
    else cJSON_AddNullToObject(root, "title");
    cJSON_AddBoolToObject(root, "has_password", has_password);
    cJSON_AddBoolToObject(root, "has_mobile_route", mobile_url != NULL && mobile_url[0] != '\0');
    cJSON_AddBoolToObject(root, "has_ab_split", alt_url != NULL && alt_url[0] != '\0' && alt_weight > 0);
    cJSON_AddBoolToObject(root, "has_geo_route", geo_country != NULL && geo_country[0] != '\0' && geo_url != NULL && geo_url[0] != '\0');
    if (geo_country && geo_country[0]) cJSON_AddStringToObject(root, "geo_country", geo_country);
    else cJSON_AddNullToObject(root, "geo_country");
    int has_time_route = (time_url != NULL && time_url[0] != '\0' && time_start >= 0 && time_end >= 0 && time_start != time_end);
    cJSON_AddBoolToObject(root, "has_time_route", has_time_route);
    cJSON_AddNumberToObject(root, "time_start_hour", has_time_route ? time_start : -1);
    cJSON_AddNumberToObject(root, "time_end_hour", has_time_route ? time_end : -1);
    cJSON_AddBoolToObject(root, "interstitial", interstitial != 0);
    cJSON_AddBoolToObject(root, "forward_query", forward_query != 0);
    cJSON_AddNumberToObject(root, "alt_weight", alt_weight);
    cJSON_AddNumberToObject(root, "redirect_code", redirect_code);
    cJSON_AddNumberToObject(root, "max_clicks", max_clicks);
    int stats_private = sqlite3_column_int(stmt, 24);
    cJSON_AddBoolToObject(root, "stats_private", stats_private);
    if (stats_private) cJSON_AddNullToObject(root, "total_visits");
    else cJSON_AddNumberToObject(root, "total_visits", clicks_count);

    // Never disclose target URL on password-protected or inactive links
    if (!has_password && strcmp(status, "active") == 0 && url) {
        char domain[256];
        classify_referrer(url, NULL, domain, sizeof(domain));
        cJSON_AddStringToObject(root, "target_url", url);
        cJSON_AddStringToObject(root, "target_domain", domain);
        if (alt_url && alt_url[0] && alt_weight > 0) {
            cJSON_AddStringToObject(root, "alt_url", alt_url);
        } else {
            cJSON_AddNullToObject(root, "alt_url");
        }
    } else {
        cJSON_AddNullToObject(root, "target_url");
        cJSON_AddNullToObject(root, "target_domain");
        cJSON_AddNullToObject(root, "alt_url");
    }

    sqlite3_finalize(stmt);
    char *json = cJSON_PrintUnformatted(root);
    cJSON_Delete(root);
    return json;
}

// A page is public only through an explicit "bio-<name>" tag. Ordinary tags are private
// labels: they must never expose links whose random slug is their only protection.
char *get_bio_collection_json(const char *profile) {
    DB_GUARD();
    if (!profile || !is_valid_slug(profile, 24U)) return NULL;

    char tag_query[32];
    int n = snprintf(tag_query, sizeof(tag_query), "bio-%s", profile);
    if (n < 0 || (size_t)n >= sizeof(tag_query)) return NULL;

    static const char sql[] =
        "SELECT slug, url, COALESCE(title, slug), "
        "CASE WHEN COALESCE(stats_private, 0) = 1 THEN NULL ELSE COALESCE(clicks_count, 0) END, created_at "
        "FROM links "
        "WHERE COALESCE(is_active, 1) = 1 "
        "AND (password IS NULL OR password = '') "
        "AND (expires_at IS NULL OR datetime('now') <= expires_at) "
        "AND (activates_at IS NULL OR datetime('now') >= activates_at) "
        "AND (COALESCE(max_clicks, 0) = 0 OR COALESCE(clicks_count, 0) < max_clicks) "
        "AND instr(',' || lower(COALESCE(tags, '')) || ',', ',' || lower(?) || ',') > 0 "
        "ORDER BY created_at DESC LIMIT 50;";

    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK) return NULL;
    sqlite3_bind_text(stmt, 1, tag_query, -1, SQLITE_TRANSIENT);

    cJSON *root = cJSON_CreateObject();
    cJSON *items = cJSON_CreateArray();
    if (!root || !items) {
        cJSON_Delete(root);
        cJSON_Delete(items);
        sqlite3_finalize(stmt);
        return NULL;
    }

    cJSON_AddStringToObject(root, "profile", profile);
    while (sqlite3_step(stmt) == SQLITE_ROW) {
        const char *slug = (const char *)sqlite3_column_text(stmt, 0);
        const char *url = (const char *)sqlite3_column_text(stmt, 1);
        const char *title = (const char *)sqlite3_column_text(stmt, 2);
        int clicks = sqlite3_column_int(stmt, 3);
        const char *created = (const char *)sqlite3_column_text(stmt, 4);

        cJSON *obj = cJSON_CreateObject();
        if (obj && slug && url) {
            cJSON_AddStringToObject(obj, "slug", slug);
            cJSON_AddStringToObject(obj, "url", url);
            cJSON_AddStringToObject(obj, "title", title ? title : slug);
            if (sqlite3_column_type(stmt, 3) != SQLITE_NULL) cJSON_AddNumberToObject(obj, "clicks", clicks);
            cJSON_AddStringToObject(obj, "created_at", created ? created : "");
            cJSON_AddItemToArray(items, obj);
        } else {
            cJSON_Delete(obj);
        }
    }
    sqlite3_finalize(stmt);
    cJSON_AddItemToObject(root, "links", items);
    char *json = cJSON_PrintUnformatted(root);
    cJSON_Delete(root);
    return json;
}

static void sanitize_vcard_text(const char *input, char *output, size_t output_len) {
    if (!output || output_len == 0) return;
    output[0] = '\0';
    if (!input) return;

    size_t pos = 0;
    for (size_t i = 0; input[i] != '\0' && pos + 1U < output_len; i++) {
        unsigned char c = (unsigned char)input[i];
        if (c < 0x20U || c == 0x7fU || c == ';' || c == ':' || c == '\\') {
            output[pos++] = ' ';
        } else {
            output[pos++] = (char)c;
        }
    }
    output[pos] = '\0';
}

char *get_bio_vcard(const char *profile, const char *base_url) {
    DB_GUARD();
    if (!profile || !is_valid_slug(profile, 24U)) return NULL;
    const char *safe_base = (base_url && base_url[0]) ? base_url : "https://c.micutu.com";

    char tag_query[32];
    int n = snprintf(tag_query, sizeof(tag_query), "bio-%s", profile);
    if (n < 0 || (size_t)n >= sizeof(tag_query)) return NULL;

    static const char sql[] =
        "SELECT slug, COALESCE(title, slug) "
        "FROM links "
        "WHERE COALESCE(is_active, 1) = 1 "
        "AND (password IS NULL OR password = '') "
        "AND (expires_at IS NULL OR datetime('now') <= expires_at) "
        "AND (activates_at IS NULL OR datetime('now') >= activates_at) "
        "AND (COALESCE(max_clicks, 0) = 0 OR COALESCE(clicks_count, 0) < max_clicks) "
        "AND instr(',' || lower(COALESCE(tags, '')) || ',', ',' || lower(?) || ',') > 0 "
        "ORDER BY created_at DESC LIMIT 10;";

    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK) return NULL;
    sqlite3_bind_text(stmt, 1, tag_query, -1, SQLITE_TRANSIENT);

    size_t cap = 4096U;
    char *vcf = malloc(cap);
    if (!vcf) {
        sqlite3_finalize(stmt);
        return NULL;
    }

    int head = snprintf(
        vcf, cap,
        "BEGIN:VCARD\r\n"
        "VERSION:3.0\r\n"
        "FN:@%s (c.micutu.com Bio Hub)\r\n"
        "N:%s;@;;;\r\n"
        "ORG:c.micutu.com Link-in-Bio\r\n"
        "URL:%s/bio/%s\r\n",
        profile, profile, safe_base, profile);
    size_t pos = (head > 0 && (size_t)head < cap) ? (size_t)head : 0;

    int item_idx = 1;
    while (sqlite3_step(stmt) == SQLITE_ROW && item_idx <= 10) {
        const char *slug = (const char *)sqlite3_column_text(stmt, 0);
        const char *title = (const char *)sqlite3_column_text(stmt, 1);
        if (!slug) continue;

        char clean_title[96];
        sanitize_vcard_text(title && title[0] ? title : slug, clean_title, sizeof(clean_title));
        if (pos + 256U >= cap) break;
        int w = snprintf(vcf + pos, cap - pos,
                         "ITEM%d.URL:%s/%s\r\n"
                         "ITEM%d.X-ABLabel:%s\r\n",
                         item_idx, safe_base, slug, item_idx, clean_title);
        if (w > 0) pos += (size_t)w;
        item_idx++;
    }
    sqlite3_finalize(stmt);

    snprintf(vcf + pos, cap - pos, "END:VCARD\r\n");
    return vcf;
}

char *get_public_trends_json(void) {
    DB_GUARD();
    cJSON *root = cJSON_CreateObject();
    if (!root) return NULL;

    int active_public_links = 0;
    int total_redirects = 0;
    int redirects_24h = 0;

    static const char summary_sql[] =
        "SELECT "
        "(SELECT COUNT(*) FROM links WHERE COALESCE(is_active, 1) = 1 "
        " AND (password IS NULL OR password = '') "
        " AND (expires_at IS NULL OR datetime('now') <= expires_at)), "
        "(SELECT COUNT(*) FROM visits), "
        "(SELECT COUNT(*) FROM visits WHERE timestamp >= datetime('now', '-24 hours'));";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db, summary_sql, -1, &stmt, NULL) == SQLITE_OK) {
        if (sqlite3_step(stmt) == SQLITE_ROW) {
            active_public_links = sqlite3_column_int(stmt, 0);
            total_redirects = sqlite3_column_int(stmt, 1);
            redirects_24h = sqlite3_column_int(stmt, 2);
        }
        sqlite3_finalize(stmt);
    }

    cJSON_AddNumberToObject(root, "active_public_links", active_public_links);
    cJSON_AddNumberToObject(root, "total_redirects", total_redirects);
    cJSON_AddNumberToObject(root, "redirects_last_24h", redirects_24h);

    cJSON *devices = cJSON_AddArrayToObject(root, "top_devices");
    if (devices && sqlite3_prepare_v2(
            db, "SELECT COALESCE(device_type, 'unknown'), COUNT(*) AS c FROM visits GROUP BY device_type ORDER BY c DESC LIMIT 6;",
            -1, &stmt, NULL) == SQLITE_OK) {
        while (sqlite3_step(stmt) == SQLITE_ROW) {
            const char *dev = (const char *)sqlite3_column_text(stmt, 0);
            int cnt = sqlite3_column_int(stmt, 1);
            cJSON *item = cJSON_CreateObject();
            if (item && dev) {
                cJSON_AddStringToObject(item, "device", dev);
                cJSON_AddNumberToObject(item, "visits", cnt);
                cJSON_AddItemToArray(devices, item);
            } else {
                cJSON_Delete(item);
            }
        }
        sqlite3_finalize(stmt);
    }

    cJSON *countries = cJSON_AddArrayToObject(root, "top_countries");
    if (countries && sqlite3_prepare_v2(
            db, "SELECT COALESCE(country_code, 'XX'), COUNT(*) AS c FROM visits WHERE COALESCE(country_code, 'XX') != 'XX' GROUP BY country_code ORDER BY c DESC LIMIT 8;",
            -1, &stmt, NULL) == SQLITE_OK) {
        while (sqlite3_step(stmt) == SQLITE_ROW) {
            const char *cc = (const char *)sqlite3_column_text(stmt, 0);
            int cnt = sqlite3_column_int(stmt, 1);
            cJSON *item = cJSON_CreateObject();
            if (item && cc) {
                cJSON_AddStringToObject(item, "country", cc);
                cJSON_AddNumberToObject(item, "visits", cnt);
                cJSON_AddItemToArray(countries, item);
            } else {
                cJSON_Delete(item);
            }
        }
        sqlite3_finalize(stmt);
    }

    cJSON *bio_tags = cJSON_AddArrayToObject(root, "featured_bio_tags");
    if (bio_tags && sqlite3_prepare_v2(
            db,
            "SELECT tags FROM links WHERE COALESCE(is_active, 1) = 1 "
            "AND (password IS NULL OR password = '') "
            "AND ',' || tags LIKE '%,bio-%' "
            "AND (expires_at IS NULL OR datetime('now') <= expires_at) "
            "ORDER BY COALESCE(clicks_count, 0) DESC, created_at DESC LIMIT 40;",
            -1, &stmt, NULL) == SQLITE_OK) {
        char seen_tags[8][32];
        int seen_count = 0;
        while (sqlite3_step(stmt) == SQLITE_ROW && seen_count < 8) {
            const char *raw_tags = (const char *)sqlite3_column_text(stmt, 0);
            if (!raw_tags) continue;
            char buf[160];
            snprintf(buf, sizeof(buf), "%s", raw_tags);
            char *saveptr = NULL;
            for (char *tok = strtok_r(buf, ",", &saveptr); tok != NULL && seen_count < 8; tok = strtok_r(NULL, ",", &saveptr)) {
                if (strncmp(tok, "bio-", 4) != 0) continue;
                const char *clean_tok = tok + 4;
                if (!is_valid_slug(clean_tok, 24U)) continue;
                int already = 0;
                for (int i = 0; i < seen_count; i++) {
                    if (strcasecmp(seen_tags[i], clean_tok) == 0) {
                        already = 1;
                        break;
                    }
                }
                if (already) continue;
                snprintf(seen_tags[seen_count], sizeof(seen_tags[seen_count]), "%s", clean_tok);
                seen_count++;

                char bio_url[48];
                snprintf(bio_url, sizeof(bio_url), "/bio/%s", clean_tok);
                cJSON *t_obj = cJSON_CreateObject();
                if (t_obj) {
                    cJSON_AddStringToObject(t_obj, "tag", clean_tok);
                    cJSON_AddStringToObject(t_obj, "bio_url", bio_url);
                    cJSON_AddItemToArray(bio_tags, t_obj);
                }
            }
        }
        sqlite3_finalize(stmt);
    }

    char *json = cJSON_PrintUnformatted(root);
    cJSON_Delete(root);
    return json;
}

static void query_db_metrics(int *total_links, int *active_links, int *expired_links,
                             int *disabled_links, int *total_visits, int *unique_visitors,
                             int *active_tokens, int *audit_events, long *db_bytes) {
    DB_GUARD();
    *total_links = *active_links = *expired_links = *disabled_links = 0;
    *total_visits = *unique_visitors = *active_tokens = *audit_events = 0;
    *db_bytes = 0;

    static const char sql[] =
        "SELECT "
        "(SELECT COUNT(*) FROM links), "
        "(SELECT COUNT(*) FROM links WHERE COALESCE(is_active, 1) = 1 AND (expires_at IS NULL OR datetime('now') <= expires_at)), "
        "(SELECT COUNT(*) FROM links WHERE expires_at IS NOT NULL AND datetime('now') > expires_at), "
        "(SELECT COUNT(*) FROM links WHERE COALESCE(is_active, 1) = 0), "
        "(SELECT COUNT(*) FROM visits), "
        "(SELECT COUNT(DISTINCT ip) FROM visits), "
        "(SELECT COUNT(*) FROM api_tokens WHERE is_active = 1), "
        "(SELECT COUNT(*) FROM audit_logs);";

    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) == SQLITE_OK) {
        if (sqlite3_step(stmt) == SQLITE_ROW) {
            *total_links = sqlite3_column_int(stmt, 0);
            *active_links = sqlite3_column_int(stmt, 1);
            *expired_links = sqlite3_column_int(stmt, 2);
            *disabled_links = sqlite3_column_int(stmt, 3);
            *total_visits = sqlite3_column_int(stmt, 4);
            *unique_visitors = sqlite3_column_int(stmt, 5);
            *active_tokens = sqlite3_column_int(stmt, 6);
            *audit_events = sqlite3_column_int(stmt, 7);
        }
        sqlite3_finalize(stmt);
    }

    long page_count = 0, page_size = 4096;
    if (sqlite3_prepare_v2(db, "PRAGMA page_count;", -1, &stmt, NULL) == SQLITE_OK) {
        if (sqlite3_step(stmt) == SQLITE_ROW) page_count = (long)sqlite3_column_int64(stmt, 0);
        sqlite3_finalize(stmt);
    }
    if (sqlite3_prepare_v2(db, "PRAGMA page_size;", -1, &stmt, NULL) == SQLITE_OK) {
        if (sqlite3_step(stmt) == SQLITE_ROW) page_size = (long)sqlite3_column_int64(stmt, 0);
        sqlite3_finalize(stmt);
    }
    *db_bytes = page_count * page_size;
}

char *get_prometheus_metrics(long uptime_seconds) {
    int total_links, active_links, expired_links, disabled_links;
    int total_visits, unique_visitors, active_tokens, audit_events;
    long db_bytes;
    query_db_metrics(&total_links, &active_links, &expired_links, &disabled_links,
                     &total_visits, &unique_visitors, &active_tokens, &audit_events, &db_bytes);

    char *buf = malloc(4096U);
    if (!buf) return NULL;
    snprintf(buf, 4096U,
             "# HELP shortener_uptime_seconds Process uptime in seconds.\n"
             "# TYPE shortener_uptime_seconds gauge\n"
             "shortener_uptime_seconds %ld\n"
             "# HELP shortener_links_total Total stored short links.\n"
             "# TYPE shortener_links_total gauge\n"
             "shortener_links_total %d\n"
             "# HELP shortener_links_active Currently active short links.\n"
             "# TYPE shortener_links_active gauge\n"
             "shortener_links_active %d\n"
             "# HELP shortener_links_expired Expired links awaiting cleanup.\n"
             "# TYPE shortener_links_expired gauge\n"
             "shortener_links_expired %d\n"
             "# HELP shortener_links_disabled Administratively disabled links.\n"
             "# TYPE shortener_links_disabled gauge\n"
             "shortener_links_disabled %d\n"
             "# HELP shortener_visits_total Total recorded link visits.\n"
             "# TYPE shortener_visits_total counter\n"
             "shortener_visits_total %d\n"
             "# HELP shortener_unique_visitors_total Total unique HMAC visitor identifiers.\n"
             "# TYPE shortener_unique_visitors_total gauge\n"
             "shortener_unique_visitors_total %d\n"
             "# HELP shortener_tokens_active Active scoped creator tokens.\n"
             "# TYPE shortener_tokens_active gauge\n"
             "shortener_tokens_active %d\n"
             "# HELP shortener_audit_events_total Total security audit log entries.\n"
             "# TYPE shortener_audit_events_total counter\n"
             "shortener_audit_events_total %d\n"
             "# HELP shortener_db_size_bytes SQLite database size in bytes.\n"
             "# TYPE shortener_db_size_bytes gauge\n"
             "shortener_db_size_bytes %ld\n"
             "# HELP shortener_phishing_domains Domains in the loaded phishing list.\n"
             "# TYPE shortener_phishing_domains gauge\n"
             "shortener_phishing_domains %zu\n"
             "# HELP shortener_phishing_list_timestamp_seconds When the phishing list was last updated.\n"
             "# TYPE shortener_phishing_list_timestamp_seconds gauge\n"
             "shortener_phishing_list_timestamp_seconds %lld\n"
             "# HELP shortener_open_reports Abuse reports waiting for the operator.\n"
             "# TYPE shortener_open_reports gauge\n"
             "shortener_open_reports %d\n",
             uptime_seconds, total_links, active_links, expired_links, disabled_links,
             total_visits, unique_visitors, active_tokens, audit_events, db_bytes,
             threats_count(), (long long)threats_updated_at(), open_reports_count());
    return buf;
}

char *get_system_diagnostics_json(long uptime_seconds) {
    int total_links, active_links, expired_links, disabled_links;
    int total_visits, unique_visitors, active_tokens, audit_events;
    long db_bytes;
    query_db_metrics(&total_links, &active_links, &expired_links, &disabled_links,
                     &total_visits, &unique_visitors, &active_tokens, &audit_events, &db_bytes);

    cJSON *root = cJSON_CreateObject();
    if (!root) return NULL;
    cJSON_AddNumberToObject(root, "uptime_seconds", (double)uptime_seconds);
    cJSON_AddNumberToObject(root, "total_links", total_links);
    cJSON_AddNumberToObject(root, "active_links", active_links);
    cJSON_AddNumberToObject(root, "expired_links", expired_links);
    cJSON_AddNumberToObject(root, "disabled_links", disabled_links);
    cJSON_AddNumberToObject(root, "total_visits", total_visits);
    cJSON_AddNumberToObject(root, "unique_visitors", unique_visitors);
    cJSON_AddNumberToObject(root, "active_tokens", active_tokens);
    cJSON_AddNumberToObject(root, "audit_events", audit_events);
    cJSON_AddNumberToObject(root, "db_size_bytes", (double)db_bytes);
    cJSON_AddNumberToObject(root, "phishing_list_domains", (double)threats_count());
    if (threats_count() > 0) cJSON_AddNumberToObject(root, "phishing_list_age_hours", (double)((time(NULL) - threats_updated_at()) / 3600));
    cJSON_AddStringToObject(root, "sqlite_version", sqlite3_libversion());
    cJSON_AddStringToObject(root, "c_standard", "C17 (ISO/IEC 9899:2018)");
    cJSON_AddStringToObject(root, "hardening", "PIE, Full RELRO, Stack Protector Strong, FORTIFY_SOURCE=3, Strict CSP");

    char *json = cJSON_PrintUnformatted(root);
    cJSON_Delete(root);
    return json;
}

int delete_link(const char *slug) {
    DB_GUARD();
    if (!slug || db_exec("begin link deletion", "BEGIN IMMEDIATE;") != 0) return -1;

    sqlite3_stmt *visits_statement = NULL;
    sqlite3_stmt *link_statement = NULL;
    int result = -1;
    if (sqlite3_prepare_v2(db, "DELETE FROM visits WHERE slug = ?;", -1, &visits_statement, NULL) != SQLITE_OK ||
        sqlite3_prepare_v2(db, "DELETE FROM links WHERE slug = ?;", -1, &link_statement, NULL) != SQLITE_OK) {
        goto cleanup;
    }
    sqlite3_bind_text(visits_statement, 1, slug, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(link_statement, 1, slug, -1, SQLITE_TRANSIENT);
    if (sqlite3_step(visits_statement) != SQLITE_DONE || sqlite3_step(link_statement) != SQLITE_DONE) goto cleanup;
    result = sqlite3_changes(db) == 1 ? 0 : -1;

cleanup:
    sqlite3_finalize(visits_statement);
    sqlite3_finalize(link_statement);
    if (result == 0 && db_exec("commit link deletion", "COMMIT;") == 0) return 0;
    db_exec("rollback link deletion", "ROLLBACK;");
    return -1;
}

int bulk_admin_action(const char *action, const char *const *slugs, int slug_count) {
    DB_GUARD();
    if (!action || !slugs || slug_count < 1 || slug_count > 50) return -1;

    int is_delete = strcmp(action, "delete") == 0;
    int is_disable = strcmp(action, "disable") == 0;
    int is_enable = strcmp(action, "enable") == 0;
    if (!is_delete && !is_disable && !is_enable) return -1;

    if (db_exec("begin bulk admin action", "BEGIN IMMEDIATE;") != 0) return -1;

    sqlite3_stmt *stmt1 = NULL;
    sqlite3_stmt *stmt2 = NULL;
    int affected = 0;

    if (is_delete) {
        if (sqlite3_prepare_v2(db, "DELETE FROM visits WHERE slug = ?;", -1, &stmt1, NULL) != SQLITE_OK ||
            sqlite3_prepare_v2(db, "DELETE FROM links WHERE slug = ?;", -1, &stmt2, NULL) != SQLITE_OK) {
            sqlite3_finalize(stmt1);
            sqlite3_finalize(stmt2);
            db_exec("rollback bulk admin action", "ROLLBACK;");
            return -1;
        }
        for (int i = 0; i < slug_count; i++) {
            if (!slugs[i] || !slugs[i][0]) continue;
            sqlite3_reset(stmt1);
            sqlite3_bind_text(stmt1, 1, slugs[i], -1, SQLITE_TRANSIENT);
            (void)sqlite3_step(stmt1);

            sqlite3_reset(stmt2);
            sqlite3_bind_text(stmt2, 1, slugs[i], -1, SQLITE_TRANSIENT);
            if (sqlite3_step(stmt2) == SQLITE_DONE) {
                affected += sqlite3_changes(db);
            }
        }
    } else {
        const char *upd_sql = is_enable
            ? "UPDATE links SET is_active = 1, locked = 0 WHERE slug = ?;"
            : "UPDATE links SET is_active = 0, locked = 1 WHERE slug = ?;";
        if (sqlite3_prepare_v2(db, upd_sql, -1, &stmt1, NULL) != SQLITE_OK) {
            db_exec("rollback bulk admin action", "ROLLBACK;");
            return -1;
        }
        for (int i = 0; i < slug_count; i++) {
            if (!slugs[i] || !slugs[i][0]) continue;
            sqlite3_reset(stmt1);
            sqlite3_bind_text(stmt1, 1, slugs[i], -1, SQLITE_TRANSIENT);
            if (sqlite3_step(stmt1) == SQLITE_DONE) {
                affected += sqlite3_changes(db);
            }
        }
    }

    sqlite3_finalize(stmt1);
    sqlite3_finalize(stmt2);
    if (db_exec("commit bulk admin action", "COMMIT;") != 0) {
        db_exec("rollback bulk admin action", "ROLLBACK;");
        return -1;
    }
    return affected;
}

int cleanup_expired_links(void) {
    DB_GUARD();
    if (db_exec("begin expiration cleanup", "BEGIN IMMEDIATE;") != 0) return -1;

    static const char delete_visits_sql[] =
        "DELETE FROM visits WHERE slug IN (SELECT slug FROM links "
        "WHERE expires_at IS NOT NULL AND datetime('now') > expires_at);";
    static const char delete_links_sql[] =
        "DELETE FROM links WHERE expires_at IS NOT NULL AND datetime('now') > expires_at;";
    if (db_exec("delete expired visits", delete_visits_sql) != 0 ||
        db_exec("delete expired links", delete_links_sql) != 0) {
        db_exec("rollback expiration cleanup", "ROLLBACK;");
        return -1;
    }

    int deleted = sqlite3_changes(db);
    if (db_exec("commit expiration cleanup", "COMMIT;") != 0) {
        db_exec("rollback expiration cleanup", "ROLLBACK;");
        return -1;
    }
    return deleted;
}

int cleanup_old_analytics(int retention_days) {
    DB_GUARD();
    if (retention_days < 1 || retention_days > 3650) return -1;

    static const char sql[] =
        "DELETE FROM visits WHERE timestamp < datetime('now', '-' || ? || ' days');";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK) return -1;
    sqlite3_bind_int(stmt, 1, retention_days);
    int rc = sqlite3_step(stmt);
    int deleted = sqlite3_changes(db);
    sqlite3_finalize(stmt);
    return rc == SQLITE_DONE ? deleted : -1;
}

int cleanup_audit_logs(void) {
    DB_GUARD();
    // Age bound first, then a hard cap, so the log cannot grow without limit.
    if (db_exec("purge old audit rows",
                 "DELETE FROM audit_logs WHERE created_at < datetime('now', '-365 days');") != 0) return -1;
    int deleted = sqlite3_changes(db);
    if (db_exec("cap audit rows",
                 "DELETE FROM audit_logs WHERE id <= (SELECT MAX(id) FROM audit_logs) - 50000;") != 0) return -1;
    return deleted + sqlite3_changes(db);
}

char *run_db_maintenance_json(void) {
    DB_GUARD();
    int expired_purged = cleanup_expired_links();
    if (expired_purged < 0) expired_purged = 0;

    int audit_purged = cleanup_audit_logs();
    if (audit_purged < 0) audit_purged = 0;
    sqlite3_stmt *stmt = NULL;

    (void)db_exec("pragma optimize", "PRAGMA optimize;");
    int wal_frames = 0;
    int wal_checkpointed = 0;
    if (sqlite3_prepare_v2(db, "PRAGMA wal_checkpoint(TRUNCATE);", -1, &stmt, NULL) == SQLITE_OK) {
        if (sqlite3_step(stmt) == SQLITE_ROW) {
            wal_frames = sqlite3_column_int(stmt, 1);
            wal_checkpointed = sqlite3_column_int(stmt, 2);
        }
        sqlite3_finalize(stmt);
    }

    int total_links, active_links, expired_links, disabled_links;
    int total_visits, unique_visitors, active_tokens, audit_events;
    long db_bytes = 0;
    query_db_metrics(&total_links, &active_links, &expired_links, &disabled_links,
                     &total_visits, &unique_visitors, &active_tokens, &audit_events, &db_bytes);

    cJSON *root = cJSON_CreateObject();
    if (!root) return NULL;
    cJSON_AddStringToObject(root, "status", "ok");
    cJSON_AddNumberToObject(root, "expired_purged", expired_purged);
    cJSON_AddNumberToObject(root, "audit_purged", audit_purged);
    cJSON_AddNumberToObject(root, "wal_frames", wal_frames);
    cJSON_AddNumberToObject(root, "wal_checkpointed", wal_checkpointed);
    cJSON_AddNumberToObject(root, "db_size_bytes", (double)db_bytes);

    char *out = cJSON_PrintUnformatted(root);
    cJSON_Delete(root);
    return out;
}

int create_api_token(const char *name, int ttl_days,
                     char *raw_token_out, size_t raw_token_len) {
    DB_GUARD();
    if (!name || !name[0] || ttl_days < 0 || !raw_token_out || raw_token_len < 42U) return -1;

    char prefix[16];
    char token_hash[65];
    if (generate_api_token(raw_token_out, raw_token_len, prefix, sizeof(prefix)) != 0 ||
        hash_api_token(raw_token_out, token_hash, sizeof(token_hash)) != 0) {
        return -1;
    }

    static const char sql[] =
        "INSERT INTO api_tokens (name, token_prefix, token_hash, expires_at, is_active) "
        "VALUES (?, ?, ?, CASE WHEN ? > 0 THEN datetime('now', '+' || ? || ' days') ELSE NULL END, 1);";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK) {
        OPENSSL_cleanse(raw_token_out, raw_token_len);
        return -1;
    }
    sqlite3_bind_text(stmt, 1, name, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, prefix, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 3, token_hash, -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(stmt, 4, ttl_days);
    sqlite3_bind_int(stmt, 5, ttl_days);
    int rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    if (rc != SQLITE_DONE) {
        OPENSSL_cleanse(raw_token_out, raw_token_len);
        return -1;
    }
    return 0;
}

int verify_creator_token(const char *raw_token, char *token_name_out, size_t name_len) {
    DB_GUARD();
    if (!raw_token || strncmp(raw_token, "csh_", 4U) != 0) return 0;

    char token_hash[65];
    if (hash_api_token(raw_token, token_hash, sizeof(token_hash)) != 0) return 0;

    static const char select_sql[] =
        "SELECT id, name FROM api_tokens WHERE token_hash = ? AND is_active = 1 "
        "AND (expires_at IS NULL OR datetime('now') <= expires_at);";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db, select_sql, -1, &stmt, NULL) != SQLITE_OK) return 0;
    sqlite3_bind_text(stmt, 1, token_hash, -1, SQLITE_TRANSIENT);

    int valid = 0;
    sqlite3_int64 token_id = 0;
    if (sqlite3_step(stmt) == SQLITE_ROW) {
        token_id = sqlite3_column_int64(stmt, 0);
        const char *name = (const char *)sqlite3_column_text(stmt, 1);
        if (token_name_out && name_len > 0) {
            snprintf(token_name_out, name_len, "token:%s", name ? name : "scoped");
        }
        valid = 1;
    }
    sqlite3_finalize(stmt);

    if (valid) {
        static const char update_sql[] =
            "UPDATE api_tokens SET last_used_at = CURRENT_TIMESTAMP, usage_count = usage_count + 1 WHERE id = ?;";
        if (sqlite3_prepare_v2(db, update_sql, -1, &stmt, NULL) == SQLITE_OK) {
            sqlite3_bind_int64(stmt, 1, token_id);
            (void)sqlite3_step(stmt);
            sqlite3_finalize(stmt);
        }
    }
    return valid;
}

char *list_api_tokens_json(void) {
    DB_GUARD();
    static const char sql[] =
        "SELECT id, name, token_prefix, created_at, expires_at, last_used_at, usage_count, is_active "
        "FROM api_tokens ORDER BY created_at DESC LIMIT 100;";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK) return NULL;

    cJSON *arr = cJSON_CreateArray();
    if (!arr) {
        sqlite3_finalize(stmt);
        return NULL;
    }

    while (sqlite3_step(stmt) == SQLITE_ROW) {
        cJSON *obj = cJSON_CreateObject();
        if (!obj) break;
        const char *name = (const char *)sqlite3_column_text(stmt, 1);
        const char *prefix = (const char *)sqlite3_column_text(stmt, 2);
        const char *created = (const char *)sqlite3_column_text(stmt, 3);
        const char *expires = (const char *)sqlite3_column_text(stmt, 4);
        const char *last_used = (const char *)sqlite3_column_text(stmt, 5);

        cJSON_AddNumberToObject(obj, "id", sqlite3_column_int(stmt, 0));
        cJSON_AddStringToObject(obj, "name", name ? name : "");
        cJSON_AddStringToObject(obj, "token_prefix", prefix ? prefix : "");
        cJSON_AddStringToObject(obj, "created_at", created ? created : "");
        if (expires) cJSON_AddStringToObject(obj, "expires_at", expires);
        else cJSON_AddNullToObject(obj, "expires_at");
        if (last_used) cJSON_AddStringToObject(obj, "last_used_at", last_used);
        else cJSON_AddNullToObject(obj, "last_used_at");
        cJSON_AddNumberToObject(obj, "usage_count", sqlite3_column_int(stmt, 6));
        cJSON_AddBoolToObject(obj, "is_active", sqlite3_column_int(stmt, 7));
        cJSON_AddItemToArray(arr, obj);
    }
    sqlite3_finalize(stmt);
    char *json = cJSON_PrintUnformatted(arr);
    cJSON_Delete(arr);
    return json;
}

int revoke_api_token(int token_id) {
    DB_GUARD();
    if (token_id < 1) return -1;
    static const char sql[] = "DELETE FROM api_tokens WHERE id = ?;";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK) return -1;
    sqlite3_bind_int(stmt, 1, token_id);
    int rc = sqlite3_step(stmt);
    int changes = sqlite3_changes(db);
    sqlite3_finalize(stmt);
    return (rc == SQLITE_DONE && changes == 1) ? 0 : -1;
}

int record_audit_event(const char *event_type, const char *actor,
                       const char *target, const char *ip, const char *details) {
    DB_GUARD();
    if (!event_type || !actor) return -1;

    static const char sql[] =
        "INSERT INTO audit_logs (event_type, actor, target, ip_hash, details) VALUES (?, ?, ?, ?, ?);";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK) return -1;

    char ip_hash[ANALYTICS_HASH_LEN];
    const char *stored_ip = NULL;
    if (ip && hash_visitor_ip(ip, ip_hash, sizeof(ip_hash)) == 0) {
        stored_ip = ip_hash;
    }

    sqlite3_bind_text(stmt, 1, event_type, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, actor, -1, SQLITE_TRANSIENT);
    if (target && target[0]) sqlite3_bind_text(stmt, 3, target, -1, SQLITE_TRANSIENT);
    else sqlite3_bind_null(stmt, 3);
    if (stored_ip) sqlite3_bind_text(stmt, 4, stored_ip, -1, SQLITE_TRANSIENT);
    else sqlite3_bind_null(stmt, 4);
    if (details && details[0]) sqlite3_bind_text(stmt, 5, details, -1, SQLITE_TRANSIENT);
    else sqlite3_bind_null(stmt, 5);

    int rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    return rc == SQLITE_DONE ? 0 : -1;
}

char *get_audit_logs_json(int limit) {
    DB_GUARD();
    if (limit < 1 || limit > 500) limit = 100;
    static const char sql[] =
        "SELECT id, event_type, actor, target, details, created_at "
        "FROM audit_logs ORDER BY id DESC LIMIT ?;";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK) return NULL;
    sqlite3_bind_int(stmt, 1, limit);

    cJSON *arr = cJSON_CreateArray();
    if (!arr) {
        sqlite3_finalize(stmt);
        return NULL;
    }

    while (sqlite3_step(stmt) == SQLITE_ROW) {
        cJSON *obj = cJSON_CreateObject();
        if (!obj) break;
        const char *ev = (const char *)sqlite3_column_text(stmt, 1);
        const char *actor = (const char *)sqlite3_column_text(stmt, 2);
        const char *target = (const char *)sqlite3_column_text(stmt, 3);
        const char *details = (const char *)sqlite3_column_text(stmt, 4);
        const char *created = (const char *)sqlite3_column_text(stmt, 5);

        cJSON_AddNumberToObject(obj, "id", sqlite3_column_int(stmt, 0));
        cJSON_AddStringToObject(obj, "event_type", ev ? ev : "");
        cJSON_AddStringToObject(obj, "actor", actor ? actor : "");
        if (target) cJSON_AddStringToObject(obj, "target", target);
        else cJSON_AddNullToObject(obj, "target");
        if (details) cJSON_AddStringToObject(obj, "details", details);
        else cJSON_AddNullToObject(obj, "details");
        cJSON_AddStringToObject(obj, "created_at", created ? created : "");
        cJSON_AddItemToArray(arr, obj);
    }
    sqlite3_finalize(stmt);
    char *json = cJSON_PrintUnformatted(arr);
    cJSON_Delete(arr);
    return json;
}

char *query_admin_links_json(const char *search, const char *tag,
                             const char *status_filter, int limit, int offset) {
    DB_GUARD();
    if (limit < 1 || limit > 1000) limit = 1000;
    if (offset < 0) offset = 0;

    static const char sql[] =
        "SELECT l.slug, l.url, l.created_at, l.expires_at, l.activates_at, "
        "(l.password IS NOT NULL AND l.password != '') AS has_password, "
        "COALESCE(l.is_active, 1) AS is_active, "
        "COALESCE(l.max_clicks, 0) AS max_clicks, "
        "COALESCE(l.clicks_count, 0) AS total_visits, "
        "(SELECT COUNT(DISTINCT v.ip) FROM visits v WHERE v.slug = l.slug) AS unique_visits, "
        "l.title, l.tags, "
        "(l.expires_at IS NOT NULL AND datetime('now') > l.expires_at) AS is_expired, "
        "l.mobile_url, l.alt_url, COALESCE(l.alt_weight, 0), "
        "l.geo_country, l.geo_url, COALESCE(l.redirect_code, 302), "
        "COALESCE(l.interstitial, 0), COALESCE(l.stats_private, 0), l.created_by, "
        "(SELECT COUNT(*) FROM reports r WHERE r.slug = l.slug AND r.status = 'open') "
        "FROM links l "
        "WHERE (? IS NULL OR l.slug LIKE '%' || ? || '%' OR l.url LIKE '%' || ? || '%' OR COALESCE(l.title, '') LIKE '%' || ? || '%') "
        "AND (? IS NULL OR ',' || COALESCE(l.tags, '') || ',' LIKE '%,' || ? || ',%') "
        "AND (? IS NULL "
        "     OR (? = 'active' AND COALESCE(l.is_active, 1) = 1 AND (l.expires_at IS NULL OR datetime('now') <= l.expires_at)) "
        "     OR (? = 'expired' AND l.expires_at IS NOT NULL AND datetime('now') > l.expires_at) "
        "     OR (? = 'disabled' AND COALESCE(l.is_active, 1) = 0)) "
        "ORDER BY l.created_at DESC LIMIT ? OFFSET ?;";

    sqlite3_stmt *statement = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &statement, NULL) != SQLITE_OK) return NULL;

    const char *q = (search && search[0]) ? search : NULL;
    const char *t = (tag && tag[0]) ? tag : NULL;
    const char *st = (status_filter && status_filter[0]) ? status_filter : NULL;

    for (int i = 1; i <= 4; i++) {
        if (q) sqlite3_bind_text(statement, i, q, -1, SQLITE_TRANSIENT);
        else sqlite3_bind_null(statement, i);
    }
    for (int i = 5; i <= 6; i++) {
        if (t) sqlite3_bind_text(statement, i, t, -1, SQLITE_TRANSIENT);
        else sqlite3_bind_null(statement, i);
    }
    for (int i = 7; i <= 10; i++) {
        if (st) sqlite3_bind_text(statement, i, st, -1, SQLITE_TRANSIENT);
        else sqlite3_bind_null(statement, i);
    }
    sqlite3_bind_int(statement, 11, limit);
    sqlite3_bind_int(statement, 12, offset);

    cJSON *links = cJSON_CreateArray();
    if (!links) {
        sqlite3_finalize(statement);
        return NULL;
    }

    int success = 1;
    while (sqlite3_step(statement) == SQLITE_ROW) {
        cJSON *item = cJSON_CreateObject();
        const char *slug = (const char *)sqlite3_column_text(statement, 0);
        const char *url = (const char *)sqlite3_column_text(statement, 1);
        const char *created = (const char *)sqlite3_column_text(statement, 2);
        const char *expires = (const char *)sqlite3_column_text(statement, 3);
        const char *activates = (const char *)sqlite3_column_text(statement, 4);
        const char *title = (const char *)sqlite3_column_text(statement, 10);
        const char *tags = (const char *)sqlite3_column_text(statement, 11);
        const char *mobile_url = (const char *)sqlite3_column_text(statement, 13);
        const char *alt_url = (const char *)sqlite3_column_text(statement, 14);
        int alt_weight = sqlite3_column_int(statement, 15);
        const char *geo_country = (const char *)sqlite3_column_text(statement, 16);
        const char *geo_url = (const char *)sqlite3_column_text(statement, 17);
        int redirect_code = sqlite3_column_int(statement, 18);

        if (!item || !cJSON_AddStringToObject(item, "slug", slug ? slug : "") ||
            !cJSON_AddStringToObject(item, "url", url ? url : "") ||
            !(mobile_url ? cJSON_AddStringToObject(item, "mobile_url", mobile_url)
                         : cJSON_AddNullToObject(item, "mobile_url")) ||
            !(alt_url ? cJSON_AddStringToObject(item, "alt_url", alt_url)
                      : cJSON_AddNullToObject(item, "alt_url")) ||
            !cJSON_AddNumberToObject(item, "alt_weight", alt_weight) ||
            !(geo_country ? cJSON_AddStringToObject(item, "geo_country", geo_country)
                          : cJSON_AddNullToObject(item, "geo_country")) ||
            !(geo_url ? cJSON_AddStringToObject(item, "geo_url", geo_url)
                      : cJSON_AddNullToObject(item, "geo_url")) ||
            !cJSON_AddNumberToObject(item, "redirect_code", redirect_code) ||
            !cJSON_AddBoolToObject(item, "interstitial", sqlite3_column_int(statement, 19)) ||
            !cJSON_AddBoolToObject(item, "stats_private", sqlite3_column_int(statement, 20)) ||
            !cJSON_AddNumberToObject(item, "open_reports", sqlite3_column_int(statement, 22)) ||
            !cJSON_AddStringToObject(item, "created_by", sqlite3_column_text(statement, 21)
                                     ? (const char *)sqlite3_column_text(statement, 21) : "") ||
            !cJSON_AddStringToObject(item, "created_at", created ? created : "") ||
            !(expires ? cJSON_AddStringToObject(item, "expires_at", expires)
                      : cJSON_AddNullToObject(item, "expires_at")) ||
            !(activates ? cJSON_AddStringToObject(item, "activates_at", activates)
                        : cJSON_AddNullToObject(item, "activates_at")) ||
            !cJSON_AddBoolToObject(item, "has_password", sqlite3_column_int(statement, 5)) ||
            !cJSON_AddBoolToObject(item, "is_active", sqlite3_column_int(statement, 6)) ||
            !cJSON_AddNumberToObject(item, "max_clicks", sqlite3_column_double(statement, 7)) ||
            !cJSON_AddNumberToObject(item, "total_visits", sqlite3_column_double(statement, 8)) ||
            !cJSON_AddNumberToObject(item, "unique_visitors", sqlite3_column_double(statement, 9)) ||
            !(title ? cJSON_AddStringToObject(item, "title", title)
                    : cJSON_AddNullToObject(item, "title")) ||
            !(tags ? cJSON_AddStringToObject(item, "tags", tags)
                   : cJSON_AddNullToObject(item, "tags")) ||
            !cJSON_AddBoolToObject(item, "is_expired", sqlite3_column_int(statement, 12))) {
            cJSON_Delete(item);
            success = 0;
            break;
        }
        cJSON_AddItemToArray(links, item);
    }
    sqlite3_finalize(statement);
    if (!success) {
        cJSON_Delete(links);
        return NULL;
    }

    char *json = cJSON_PrintUnformatted(links);
    cJSON_Delete(links);
    return json;
}

char *get_all_links_json(void) {
    return query_admin_links_json(NULL, NULL, NULL, 1000, 0);
}

char *export_links_csv(void) {
    DB_GUARD();
    static const char sql[] =
        "SELECT l.slug, l.url, COALESCE(l.title, ''), COALESCE(l.tags, ''), "
        "l.created_at, COALESCE(l.expires_at, ''), "
        "CASE WHEN l.password IS NOT NULL AND l.password != '' THEN 'yes' ELSE 'no' END, "
        "COALESCE(l.is_active, 1), COALESCE(l.max_clicks, 0), COALESCE(l.clicks_count, 0), "
        "(SELECT COUNT(DISTINCT v.ip) FROM visits v WHERE v.slug = l.slug) "
        "FROM links l ORDER BY l.created_at DESC LIMIT 2000;";

    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK) return NULL;

    size_t cap = 16384U;
    size_t len = 0;
    char *csv = malloc(cap);
    if (!csv) {
        sqlite3_finalize(stmt);
        return NULL;
    }

    const char *header = "slug,url,title,tags,created_at,expires_at,has_password,is_active,max_clicks,total_visits,unique_visitors\r\n";
    size_t header_len = strlen(header);
    memcpy(csv, header, header_len + 1U);
    len = header_len;

    while (sqlite3_step(stmt) == SQLITE_ROW) {
        char slug_csv[128], url_csv[4200], title_csv[512], tags_csv[512];
        char created_csv[128], expires_csv[128], pwd_csv[32];

        sanitize_csv_field((const char *)sqlite3_column_text(stmt, 0), slug_csv, sizeof(slug_csv));
        sanitize_csv_field((const char *)sqlite3_column_text(stmt, 1), url_csv, sizeof(url_csv));
        sanitize_csv_field((const char *)sqlite3_column_text(stmt, 2), title_csv, sizeof(title_csv));
        sanitize_csv_field((const char *)sqlite3_column_text(stmt, 3), tags_csv, sizeof(tags_csv));
        sanitize_csv_field((const char *)sqlite3_column_text(stmt, 4), created_csv, sizeof(created_csv));
        sanitize_csv_field((const char *)sqlite3_column_text(stmt, 5), expires_csv, sizeof(expires_csv));
        sanitize_csv_field((const char *)sqlite3_column_text(stmt, 6), pwd_csv, sizeof(pwd_csv));

        int is_active = sqlite3_column_int(stmt, 7);
        int max_clicks = sqlite3_column_int(stmt, 8);
        int total_visits = sqlite3_column_int(stmt, 9);
        int unique_visits = sqlite3_column_int(stmt, 10);

        char row_buf[6000];
        int row_len = snprintf(row_buf, sizeof(row_buf), "%s,%s,%s,%s,%s,%s,%s,%d,%d,%d,%d\r\n",
                               slug_csv, url_csv, title_csv, tags_csv, created_csv, expires_csv,
                               pwd_csv, is_active, max_clicks, total_visits, unique_visits);
        if (row_len < 0 || (size_t)row_len >= sizeof(row_buf)) continue;

        if (len + (size_t)row_len + 1U > cap) {
            size_t new_cap = cap * 2U + (size_t)row_len;
            char *grown = realloc(csv, new_cap);
            if (!grown) {
                free(csv);
                sqlite3_finalize(stmt);
                return NULL;
            }
            csv = grown;
            cap = new_cap;
        }
        memcpy(csv + len, row_buf, (size_t)row_len);
        len += (size_t)row_len;
        csv[len] = '\0';
    }
    sqlite3_finalize(stmt);
    return csv;
}

// Columns carried by a snapshot, in the order used by both export and import.
enum snapshot_kind { SNAP_TEXT, SNAP_INT };
struct snapshot_column {
    const char *name;
    enum snapshot_kind kind;
};

static const struct snapshot_column k_snapshot_columns[] = {
    { "slug", SNAP_TEXT }, { "url", SNAP_TEXT }, { "password", SNAP_TEXT },
    { "expires_at", SNAP_TEXT }, { "activates_at", SNAP_TEXT }, { "created_at", SNAP_TEXT },
    { "title", SNAP_TEXT }, { "tags", SNAP_TEXT }, { "mobile_url", SNAP_TEXT },
    { "alt_url", SNAP_TEXT }, { "geo_country", SNAP_TEXT }, { "geo_url", SNAP_TEXT },
    { "time_url", SNAP_TEXT }, { "manage_hash", SNAP_TEXT },
    { "created_by", SNAP_TEXT },
    { "is_active", SNAP_INT }, { "max_clicks", SNAP_INT }, { "clicks_count", SNAP_INT },
    { "alt_weight", SNAP_INT }, { "redirect_code", SNAP_INT }, { "interstitial", SNAP_INT },
    { "forward_query", SNAP_INT }, { "time_start_hour", SNAP_INT }, { "time_end_hour", SNAP_INT },
    { "stats_private", SNAP_INT }, { "locked", SNAP_INT }
};
#define SNAPSHOT_COLUMNS (sizeof(k_snapshot_columns) / sizeof(k_snapshot_columns[0]))
#define SNAPSHOT_MAX_LINKS 20000

// The stored password is a PBKDF2 hash. It is exported under an explicit name so that
// restoring a snapshot can never silently turn a protected link into a public one.
static const char *snapshot_key(const char *column) {
    return strcmp(column, "password") == 0 ? "password_hash" : column;
}

static int build_snapshot_sql(char *sql, size_t sql_len, const char *prefix, const char *suffix) {
    size_t pos = 0;
    int n = snprintf(sql, sql_len, "%s", prefix);
    if (n < 0 || (size_t)n >= sql_len) return -1;
    pos = (size_t)n;
    for (size_t i = 0; i < SNAPSHOT_COLUMNS; i++) {
        n = snprintf(sql + pos, sql_len - pos, "%s%s", i ? ", " : "", k_snapshot_columns[i].name);
        if (n < 0 || (size_t)n >= sql_len - pos) return -1;
        pos += (size_t)n;
    }
    n = snprintf(sql + pos, sql_len - pos, "%s", suffix);
    return n < 0 || (size_t)n >= sql_len - pos ? -1 : 0;
}

char *export_links_backup_json(void) {
    DB_GUARD();
    char sql[768];
    if (build_snapshot_sql(sql, sizeof(sql), "SELECT ", " FROM links ORDER BY id;") != 0) return NULL;
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK) return NULL;

    cJSON *root = cJSON_CreateObject();
    cJSON *links = cJSON_CreateArray();
    if (!root || !links) {
        cJSON_Delete(root);
        cJSON_Delete(links);
        sqlite3_finalize(stmt);
        return NULL;
    }

    int ok = 1;
    while (ok && sqlite3_step(stmt) == SQLITE_ROW) {
        cJSON *item = cJSON_CreateObject();
        for (size_t i = 0; item && i < SNAPSHOT_COLUMNS; i++) {
            const char *key = snapshot_key(k_snapshot_columns[i].name);
            int column = (int)i;
            if (sqlite3_column_type(stmt, column) == SQLITE_NULL) continue;
            if (k_snapshot_columns[i].kind == SNAP_INT) {
                ok = ok && cJSON_AddNumberToObject(item, key, sqlite3_column_double(stmt, column)) != NULL;
            } else {
                ok = ok && cJSON_AddStringToObject(item, key, (const char *)sqlite3_column_text(stmt, column)) != NULL;
            }
        }
        if (!item || !ok) {
            cJSON_Delete(item);
            ok = 0;
        } else {
            cJSON_AddItemToArray(links, item);
        }
    }
    sqlite3_finalize(stmt);

    time_t now = time(NULL);
    struct tm tm_utc;
    char iso_ts[32] = {0};
    if (gmtime_r(&now, &tm_utc)) strftime(iso_ts, sizeof(iso_ts), "%Y-%m-%dT%H:%M:%SZ", &tm_utc);

    cJSON_AddStringToObject(root, "format", "c.micutu.com-snapshot-v2");
    cJSON_AddStringToObject(root, "exported_at", iso_ts);
    cJSON_AddNumberToObject(root, "count", cJSON_GetArraySize(links));
    cJSON_AddItemToObject(root, "links", links);
    char *out = ok ? cJSON_PrintUnformatted(root) : NULL;
    cJSON_Delete(root);
    return out;
}

static int is_sql_datetime(const char *value) {
    static const char pattern[] = "dddd-dd-dd dd:dd:dd";
    if (!value || strlen(value) != sizeof(pattern) - 1U) return 0;
    for (size_t i = 0; pattern[i] != '\0'; i++) {
        if (pattern[i] == 'd' ? !isdigit((unsigned char)value[i]) : value[i] != pattern[i]) return 0;
    }
    return 1;
}

static int snapshot_int(const cJSON *item, const char *key, int min_val, int max_val, int fallback) {
    const cJSON *value = cJSON_GetObjectItemCaseSensitive(item, key);
    if (cJSON_IsBool(value)) return cJSON_IsTrue(value) ? 1 : 0;
    if (!cJSON_IsNumber(value) || value->valuedouble < min_val || value->valuedouble > max_val) return fallback;
    return (int)value->valuedouble;
}

static const char *snapshot_url(const cJSON *item, const char *key, const char *base_url) {
    const char *value = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(item, key));
    if (!value || !is_safe_redirect_url(value, base_url, 2048U) || is_domain_blacklisted(value)) return NULL;
    return value;
}

static int restore_snapshot_link(sqlite3_stmt *stmt, const cJSON *item, const char *base_url) {
    const char *slug = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(item, "slug"));
    const char *url = snapshot_url(item, "url", base_url);
    if (!slug || !is_valid_slug(slug, 31U) || !url) return -1;

    const char *text[SNAPSHOT_COLUMNS] = {0};
    int number[SNAPSHOT_COLUMNS] = {0};
    int is_active = snapshot_int(item, "is_active", 0, 1, 1);

    const char *hash = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(item, "password_hash"));
    if (hash && !is_password_hash(hash) && !looks_like_legacy_salted_hash(hash)) return -1;
    // Version 1 snapshots only recorded that a password existed. Such a link comes back
    // disabled instead of public; the operator sets a new password and enables it.
    if (!hash && cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(item, "has_password"))) is_active = 0;

    int time_start = snapshot_int(item, "time_start_hour", 0, 23, -1);
    int time_end = snapshot_int(item, "time_end_hour", 0, 23, -1);
    const char *time_url = snapshot_url(item, "time_url", base_url);
    if (!time_url || time_start < 0 || time_end < 0 || time_start == time_end) {
        time_url = NULL;
        time_start = time_end = -1;
    }
    int alt_weight = snapshot_int(item, "alt_weight", 1, 99, 0);
    const char *alt_url = alt_weight > 0 ? snapshot_url(item, "alt_url", base_url) : NULL;
    int code = snapshot_int(item, "redirect_code", 301, 308, 302);
    if (code != 301 && code != 307 && code != 308) code = 302;

    for (size_t i = 0; i < SNAPSHOT_COLUMNS; i++) {
        const char *name = k_snapshot_columns[i].name;
        const char *raw = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(item, snapshot_key(name)));
        if (strcmp(name, "slug") == 0) text[i] = slug;
        else if (strcmp(name, "url") == 0) text[i] = url;
        else if (strcmp(name, "password") == 0) text[i] = hash;
        else if (strcmp(name, "expires_at") == 0 || strcmp(name, "activates_at") == 0) {
            if (raw && raw[0] && !is_sql_datetime(raw)) return -1;
            text[i] = raw && raw[0] ? raw : NULL;
        } else if (strcmp(name, "created_at") == 0) text[i] = is_sql_datetime(raw) ? raw : NULL;
        else if (strcmp(name, "title") == 0) text[i] = raw && raw[0] && strlen(raw) <= 640U && is_valid_text(raw) ? raw : NULL;
        else if (strcmp(name, "tags") == 0) text[i] = raw && raw[0] && is_valid_tag_list(raw, 128U) ? raw : NULL;
        else if (strcmp(name, "mobile_url") == 0) text[i] = snapshot_url(item, name, base_url);
        else if (strcmp(name, "geo_url") == 0) text[i] = snapshot_url(item, name, base_url);
        else if (strcmp(name, "geo_country") == 0) text[i] = raw && strlen(raw) == 2U ? raw : NULL;
        else if (strcmp(name, "alt_url") == 0) text[i] = alt_url;
        else if (strcmp(name, "time_url") == 0) text[i] = time_url;
        else if (strcmp(name, "manage_hash") == 0) text[i] = raw && strlen(raw) == 64U && strspn(raw, "0123456789abcdef") == 64U ? raw : NULL;
        else if (strcmp(name, "created_by") == 0) text[i] = raw && raw[0] && strlen(raw) <= 96U && is_valid_text(raw) ? raw : NULL;
        else if (strcmp(name, "stats_private") == 0) number[i] = snapshot_int(item, name, 0, 1, 0);
        else if (strcmp(name, "locked") == 0) number[i] = snapshot_int(item, name, 0, 1, 0);
        else if (strcmp(name, "is_active") == 0) number[i] = is_active;
        else if (strcmp(name, "max_clicks") == 0) number[i] = snapshot_int(item, name, 0, 1000000, 0);
        else if (strcmp(name, "clicks_count") == 0) number[i] = snapshot_int(item, name, 0, INT_MAX, 0);
        else if (strcmp(name, "alt_weight") == 0) number[i] = alt_url ? alt_weight : 0;
        else if (strcmp(name, "redirect_code") == 0) number[i] = code;
        else if (strcmp(name, "interstitial") == 0) number[i] = snapshot_int(item, name, 0, 1, 0);
        else if (strcmp(name, "forward_query") == 0) number[i] = snapshot_int(item, name, 0, 1, 1);
        else if (strcmp(name, "time_start_hour") == 0) number[i] = time_start;
        else if (strcmp(name, "time_end_hour") == 0) number[i] = time_end;
    }

    sqlite3_reset(stmt);
    sqlite3_clear_bindings(stmt);
    for (size_t i = 0; i < SNAPSHOT_COLUMNS; i++) {
        int index = (int)i + 1;
        if (k_snapshot_columns[i].kind == SNAP_INT) sqlite3_bind_int(stmt, index, number[i]);
        else if (text[i]) sqlite3_bind_text(stmt, index, text[i], -1, SQLITE_TRANSIENT);
        else if (strcmp(k_snapshot_columns[i].name, "created_at") == 0) {
            char now_text[32];
            time_t now = time(NULL);
            struct tm tm_utc;
            if (!gmtime_r(&now, &tm_utc)) return -1;
            strftime(now_text, sizeof(now_text), "%Y-%m-%d %H:%M:%S", &tm_utc);
            sqlite3_bind_text(stmt, index, now_text, -1, SQLITE_TRANSIENT);
        }
    }
    return sqlite3_step(stmt) == SQLITE_DONE && sqlite3_changes(db) == 1 ? 0 : -1;
}

int import_links_backup_json(const cJSON *root, const char *base_url,
                             int *restored_out, int *skipped_out) {
    if (restored_out) *restored_out = 0;
    if (skipped_out) *skipped_out = 0;
    const cJSON *links = cJSON_IsArray(root) ? root : cJSON_GetObjectItemCaseSensitive(root, "links");
    if (!cJSON_IsArray(links) || cJSON_GetArraySize(links) > SNAPSHOT_MAX_LINKS) return -1;

    char sql[1024];
    char placeholders[SNAPSHOT_COLUMNS * 2U + 16U] = ") VALUES (?";
    for (size_t i = 1; i < SNAPSHOT_COLUMNS; i++) strcat(placeholders, ",?");
    strcat(placeholders, ");");
    if (build_snapshot_sql(sql, sizeof(sql), "INSERT OR IGNORE INTO links (", placeholders) != 0) return -1;

    DB_GUARD();
    if (db_exec("begin restore import", "BEGIN IMMEDIATE;") != 0) return -1;
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK) {
        db_exec("rollback restore import", "ROLLBACK;");
        return -1;
    }

    int restored = 0;
    int skipped = 0;
    const cJSON *item = NULL;
    cJSON_ArrayForEach(item, links) {
        if (cJSON_IsObject(item) && restore_snapshot_link(stmt, item, base_url) == 0) restored++;
        else skipped++;
    }

    sqlite3_finalize(stmt);
    if (db_exec("commit restore import", "COMMIT;") != 0) {
        db_exec("rollback restore import", "ROLLBACK;");
        return -1;
    }
    if (restored_out) *restored_out = restored;
    if (skipped_out) *skipped_out = skipped;
    return 0;
}

int add_domain_blacklist(const char *pattern, const char *reason) {
    DB_GUARD();
    if (!pattern || !pattern[0]) return -1;

    size_t len = strlen(pattern);
    if (len > 128U) return -1;

    char p_clean[132];
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)pattern[i];
        if (c <= 0x20 || c > 0x7e || c == '/' || c == ':' || c == '?' || c == '#') return -1;
        p_clean[i] = (char)tolower(c);
    }
    p_clean[len] = '\0';

    static const char sql[] =
        "INSERT OR REPLACE INTO domain_blacklist (pattern, reason) VALUES (?, ?);";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK) return -1;

    sqlite3_bind_text(stmt, 1, p_clean, -1, SQLITE_TRANSIENT);
    if (reason && reason[0]) sqlite3_bind_text(stmt, 2, reason, -1, SQLITE_TRANSIENT);
    else sqlite3_bind_text(stmt, 2, "", -1, SQLITE_STATIC);

    int rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    return rc == SQLITE_DONE ? 0 : -1;
}

int remove_domain_blacklist(const char *pattern) {
    DB_GUARD();
    if (!pattern || !pattern[0]) return -1;

    char p_clean[132];
    size_t len = strlen(pattern);
    if (len > 128U) return -1;
    for (size_t i = 0; i < len; i++) {
        p_clean[i] = (char)tolower((unsigned char)pattern[i]);
    }
    p_clean[len] = '\0';

    static const char sql[] = "DELETE FROM domain_blacklist WHERE pattern = ?;";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK) return -1;

    sqlite3_bind_text(stmt, 1, p_clean, -1, SQLITE_TRANSIENT);
    int rc = sqlite3_step(stmt);
    int affected = sqlite3_changes(db);
    sqlite3_finalize(stmt);
    return rc == SQLITE_DONE ? affected : -1;
}

int is_domain_blacklisted(const char *url_or_domain) {
    DB_GUARD();
    if (!url_or_domain || !url_or_domain[0]) return 0;

    // Anything that looks like a URL goes through the same case-insensitive parser
    // as redirect validation. An unparsable URL is treated as blocked (fail closed).
    char host[256];
    if (strstr(url_or_domain, "://")) {
        if (!extract_url_hostname(url_or_domain, host, sizeof(host))) return 1;
    } else {
        size_t len = strlen(url_or_domain);
        if (len >= sizeof(host)) return 1;
        for (size_t i = 0; i < len; i++) {
            host[i] = (char)tolower((unsigned char)url_or_domain[i]);
        }
        host[len] = '\0';
    }

    static const char sql[] = "SELECT pattern FROM domain_blacklist;";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK) return 1;

    int matched = 0;
    while (sqlite3_step(stmt) == SQLITE_ROW) {
        const char *pattern = (const char *)sqlite3_column_text(stmt, 0);
        if (pattern && match_domain_pattern(host, pattern)) {
            matched = 1;
            break;
        }
    }
    sqlite3_finalize(stmt);
    return matched;
}

char *get_domain_blacklist_json(void) {
    DB_GUARD();
    static const char sql[] =
        "SELECT id, pattern, COALESCE(reason, ''), created_at FROM domain_blacklist "
        "ORDER BY created_at DESC LIMIT 500;";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK) return NULL;

    cJSON *root = cJSON_CreateObject();
    cJSON *arr = cJSON_AddArrayToObject(root, "blacklist");
    if (!root || !arr) {
        cJSON_Delete(root);
        sqlite3_finalize(stmt);
        return NULL;
    }

    while (sqlite3_step(stmt) == SQLITE_ROW) {
        cJSON *item = cJSON_CreateObject();
        if (!item) continue;
        cJSON_AddNumberToObject(item, "id", sqlite3_column_int(stmt, 0));
        cJSON_AddStringToObject(item, "pattern", (const char *)sqlite3_column_text(stmt, 1));
        cJSON_AddStringToObject(item, "reason", (const char *)sqlite3_column_text(stmt, 2));
        cJSON_AddStringToObject(item, "created_at", (const char *)sqlite3_column_text(stmt, 3));
        cJSON_AddItemToArray(arr, item);
    }
    sqlite3_finalize(stmt);

    char *json = cJSON_PrintUnformatted(root);
    cJSON_Delete(root);
    return json;
}

void close_db(void) {
    if (!db) return;
    int rc = sqlite3_close_v2(db);
    if (rc != SQLITE_OK) log_error("Could not close database cleanly: %s", sqlite3_errstr(rc));
    db = NULL;
}
