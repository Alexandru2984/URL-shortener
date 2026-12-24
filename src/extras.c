#include "extras.h"
#include "db.h"
#include "db_internal.h"
#include "threats.h"
#include "utils.h"
#include <openssl/crypto.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_STORED_NOTES 20000
#define MAX_OPEN_REPORTS 5000

int extras_init(void) {
    return db_exec("create notes and reports",
        "CREATE TABLE IF NOT EXISTS notes ("
        "id TEXT PRIMARY KEY, ciphertext TEXT NOT NULL, "
        "created_at DATETIME DEFAULT CURRENT_TIMESTAMP, expires_at DATETIME NOT NULL) WITHOUT ROWID;"
        "CREATE INDEX IF NOT EXISTS idx_notes_expires ON notes(expires_at);"
        "CREATE TABLE IF NOT EXISTS reports ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT, slug TEXT NOT NULL, reason TEXT NOT NULL, details TEXT, "
        "reporter TEXT, status TEXT NOT NULL DEFAULT 'open', "
        "created_at DATETIME DEFAULT CURRENT_TIMESTAMP, UNIQUE (slug, reporter));");
}

int link_manage_check(const char *slug, const char *token) {
    char provided[65];
    char stored[65] = {0};
    if (!slug || !token || hash_api_token(token, provided, sizeof(provided)) != 0) return 0;

    DB_GUARD();
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db, "SELECT manage_hash FROM links WHERE slug = ?;", -1, &stmt, NULL) != SQLITE_OK) return 0;
    sqlite3_bind_text(stmt, 1, slug, -1, SQLITE_TRANSIENT);
    if (sqlite3_step(stmt) == SQLITE_ROW && sqlite3_column_bytes(stmt, 0) == 64) {
        memcpy(stored, sqlite3_column_text(stmt, 0), 64U);
    }
    sqlite3_finalize(stmt);
    return stored[0] != '\0' && CRYPTO_memcmp(stored, provided, 64U) == 0;
}

static void add_text(cJSON *item, const char *key, sqlite3_stmt *stmt, int column) {
    const char *value = (const char *)sqlite3_column_text(stmt, column);
    if (value) cJSON_AddStringToObject(item, key, value);
    else cJSON_AddNullToObject(item, key);
}

char *link_manage_json(const char *slug) {
    DB_GUARD();
    static const char sql[] =
        "SELECT slug, url, title, tags, created_at, expires_at, activates_at, mobile_url, alt_url, "
        "geo_url, geo_country, COALESCE(max_clicks, 0), COALESCE(clicks_count, 0), "
        "COALESCE(alt_weight, 0), COALESCE(is_active, 1), "
        "(password IS NOT NULL AND password != ''), COALESCE(interstitial, 0), "
        "COALESCE(stats_private, 0) FROM links WHERE slug = ?;";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK) return NULL;
    sqlite3_bind_text(stmt, 1, slug, -1, SQLITE_TRANSIENT);
    char *json = NULL;
    cJSON *item = sqlite3_step(stmt) == SQLITE_ROW ? cJSON_CreateObject() : NULL;
    if (item) {
        static const char *const text_keys[] = {
            "slug", "url", "title", "tags", "created_at", "expires_at", "activates_at",
            "mobile_url", "alt_url", "geo_url", "geo_country"
        };
        static const char *const number_keys[] = { "max_clicks", "total_visits", "alt_weight" };
        static const char *const flag_keys[] = { "is_active", "has_password", "interstitial", "stats_private" };
        int column = 0;
        for (size_t i = 0; i < sizeof(text_keys) / sizeof(text_keys[0]); i++) add_text(item, text_keys[i], stmt, column++);
        for (size_t i = 0; i < sizeof(number_keys) / sizeof(number_keys[0]); i++) cJSON_AddNumberToObject(item, number_keys[i], sqlite3_column_int(stmt, column++));
        for (size_t i = 0; i < sizeof(flag_keys) / sizeof(flag_keys[0]); i++) cJSON_AddBoolToObject(item, flag_keys[i], sqlite3_column_int(stmt, column++));
        json = cJSON_PrintUnformatted(item);
        cJSON_Delete(item);
    }
    sqlite3_finalize(stmt);
    return json;
}

static int count_rows(const char *sql) {
    sqlite3_stmt *stmt = NULL;
    int count = -1;
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) == SQLITE_OK && sqlite3_step(stmt) == SQLITE_ROW) {
        count = sqlite3_column_int(stmt, 0);
    }
    sqlite3_finalize(stmt);
    return count;
}

int note_create(const char *id, const char *ciphertext, int ttl_hours) {
    if (!id || !ciphertext || ttl_hours < 1) return -1;
    DB_GUARD();
    int stored = count_rows("SELECT COUNT(*) FROM notes;");
    if (stored < 0 || stored >= MAX_STORED_NOTES) return -1;
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db, "INSERT INTO notes (id, ciphertext, expires_at) "
                               "VALUES (?, ?, datetime('now', '+' || ? || ' hours'));",
                           -1, &stmt, NULL) != SQLITE_OK) return -1;
    sqlite3_bind_text(stmt, 1, id, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, ciphertext, -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(stmt, 3, ttl_hours);
    int rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    return rc == SQLITE_DONE ? 0 : -1;
}

char *note_take(const char *id) {
    DB_GUARD();
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db, "DELETE FROM notes WHERE id = ? AND expires_at > datetime('now') "
                               "RETURNING ciphertext;", -1, &stmt, NULL) != SQLITE_OK) return NULL;
    sqlite3_bind_text(stmt, 1, id, -1, SQLITE_TRANSIENT);
    char *ciphertext = NULL;
    if (sqlite3_step(stmt) == SQLITE_ROW) {
        const char *value = (const char *)sqlite3_column_text(stmt, 0);
        ciphertext = value ? strdup(value) : NULL;
        (void)sqlite3_step(stmt);
    }
    sqlite3_finalize(stmt);
    return ciphertext;
}

int cleanup_notes(void) {
    DB_GUARD();
    if (db_exec("purge expired notes", "DELETE FROM notes WHERE expires_at <= datetime('now');") != 0) return -1;
    int deleted = sqlite3_changes(db);
    (void)db_exec("purge old reports", "DELETE FROM reports WHERE status != 'open' AND created_at < datetime('now', '-180 days');");
    return deleted;
}

static int store_report(const char *slug, const char *reason, const char *details, const char *reporter) {
    DB_GUARD();
    int open_reports = open_reports_count();
    if (open_reports < 0 || open_reports >= MAX_OPEN_REPORTS) return -1;
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db, "INSERT OR IGNORE INTO reports (slug, reason, details, reporter) VALUES (?, ?, ?, ?);",
                           -1, &stmt, NULL) != SQLITE_OK) return -1;
    sqlite3_bind_text(stmt, 1, slug, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, reason, -1, SQLITE_TRANSIENT);
    bind_optional_text(stmt, 3, details);
    bind_optional_text(stmt, 4, reporter);
    int rc = sqlite3_step(stmt);
    int stored = sqlite3_changes(db);
    sqlite3_finalize(stmt);
    if (rc != SQLITE_DONE) return -1;
    return stored == 1 ? 0 : 1;
}

int report_create(const char *slug, const char *reason, const char *details, const char *ip) {
    char reporter[96] = {0};
    (void)hash_visitor_ip(ip, reporter, sizeof(reporter));
    return store_report(slug, reason, details, reporter);
}

int public_link_reports(const char *slug) {
    DB_GUARD();
    sqlite3_stmt *stmt = NULL;
    // A network can report a link only once: (slug, reporter) is unique. The automatic report
    // does not count, because the phishing list is compared again on every visit.
    if (sqlite3_prepare_v2(db, "SELECT COUNT(*) FROM reports r JOIN links l ON l.slug = r.slug "
                               "WHERE r.slug = ? AND r.status = 'open' AND r.reporter IS NOT 'phishing-list' "
                               "AND l.created_by = 'public';",
                           -1, &stmt, NULL) != SQLITE_OK) return 0;
    sqlite3_bind_text(stmt, 1, slug, -1, SQLITE_TRANSIENT);
    int count = sqlite3_step(stmt) == SQLITE_ROW ? sqlite3_column_int(stmt, 0) : 0;
    sqlite3_finalize(stmt);
    return count;
}

int report_threat_links(void) {
    if (threats_count() == 0) return 0;
    DB_GUARD();
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db, "SELECT slug, url, mobile_url, alt_url, geo_url, time_url FROM links "
                               "WHERE COALESCE(is_active, 1) = 1;", -1, &stmt, NULL) != SQLITE_OK) return -1;
    int reported = 0;
    while (sqlite3_step(stmt) == SQLITE_ROW) {
        for (int column = 1; column <= 5; column++) {
            const char *url = (const char *)sqlite3_column_text(stmt, column);
            char host[256];
            char details[400];
            if (!url || !is_threat_url(url) || !extract_url_hostname(url, host, sizeof(host))) continue;
            snprintf(details, sizeof(details), "Automatic check: %s is on the phishing list.", host);
            // One report per link. A dismissed one stays dismissed.
            if (store_report((const char *)sqlite3_column_text(stmt, 0), "phishing", details, "phishing-list") == 0) reported++;
            break;
        }
    }
    sqlite3_finalize(stmt);
    return reported;
}

int open_reports_count(void) {
    DB_GUARD();
    return count_rows("SELECT COUNT(*) FROM reports WHERE status = 'open';");
}

char *reports_list_json(void) {
    DB_GUARD();
    static const char sql[] =
        "SELECT r.slug, r.reason, r.details, r.status, r.created_at, l.url, r.id, "
        "COALESCE(l.is_active, 0) FROM reports r LEFT JOIN links l ON l.slug = r.slug "
        "ORDER BY r.status = 'open' DESC, r.id DESC LIMIT 200;";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK) return NULL;
    cJSON *list = cJSON_CreateArray();
    while (list && sqlite3_step(stmt) == SQLITE_ROW) {
        cJSON *item = cJSON_CreateObject();
        if (!item) break;
        static const char *const keys[] = { "slug", "reason", "details", "status", "created_at", "url" };
        for (int i = 0; i < 6; i++) add_text(item, keys[i], stmt, i);
        cJSON_AddNumberToObject(item, "id", sqlite3_column_int(stmt, 6));
        cJSON_AddBoolToObject(item, "link_active", sqlite3_column_int(stmt, 7));
        cJSON_AddItemToArray(list, item);
    }
    sqlite3_finalize(stmt);
    char *json = list ? cJSON_PrintUnformatted(list) : NULL;
    cJSON_Delete(list);
    return json;
}

static int run_with_id(const char *sql, int id) {
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK) return -1;
    sqlite3_bind_int(stmt, 1, id);
    int rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    return rc == SQLITE_DONE ? sqlite3_changes(db) : -1;
}

int report_resolve(int id, int disable_link) {
    DB_GUARD();
    if (disable_link) {
        if (run_with_id("UPDATE links SET is_active = 0, locked = 1 WHERE slug = (SELECT slug FROM reports WHERE id = ?);", id) < 0) return -1;
        // One decision settles every open report about the same link.
        return run_with_id("UPDATE reports SET status = 'disabled' WHERE status = 'open' "
                           "AND slug = (SELECT slug FROM reports WHERE id = ?);", id) > 0 ? 0 : -1;
    }
    return run_with_id("UPDATE reports SET status = 'dismissed' WHERE status = 'open' AND id = ?;", id) > 0 ? 0 : -1;
}
