#include "db.h"
#include <pthread.h>
#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int failures = 0;

#define CHECK(condition) \
    do { \
        if (!(condition)) { \
            fprintf(stderr, "check failed at %s:%d: %s\n", __FILE__, __LINE__, #condition); \
            failures++; \
        } \
    } while (0)

static void cleanup_test_files(const char *directory) {
    char path[512];
    snprintf(path, sizeof(path), "%s/data/shortener.db", directory);
    unlink(path);
    snprintf(path, sizeof(path), "%s/data/shortener.db-wal", directory);
    unlink(path);
    snprintf(path, sizeof(path), "%s/data/shortener.db-shm", directory);
    unlink(path);
    snprintf(path, sizeof(path), "%s/logs/access.log", directory);
    unlink(path);
    snprintf(path, sizeof(path), "%s/logs/error.log", directory);
    unlink(path);
    snprintf(path, sizeof(path), "%s/data", directory);
    rmdir(path);
    snprintf(path, sizeof(path), "%s/logs", directory);
    rmdir(path);
    rmdir(directory);
}

// Several visitors race for a limited link while the cleanup job opens its own transactions.
static void *race_clicks(void *arg) {
    int *won = arg;
    for (int i = 0; i < 40; i++) {
        if (record_visit("race-link", "203.0.113.9") == 0) (*won)++;
        if (i % 8 == 0 && cleanup_expired_links() < 0) *won += 1000;
    }
    return NULL;
}

int main(void) {
    char directory[64] = "/tmp/shortener-db-test.XXXXXX";
    char old_directory[512];
    char db_path[128];
    char data_path[96];
    char logs_path[96];
    CHECK(getcwd(old_directory, sizeof(old_directory)) != NULL);
    int temporary_file = mkstemp(directory);
    CHECK(temporary_file >= 0);
    if (temporary_file >= 0) {
        CHECK(close(temporary_file) == 0);
        CHECK(unlink(directory) == 0);
    }
    CHECK(mkdir(directory, 0700) == 0);
    snprintf(data_path, sizeof(data_path), "%s/data", directory);
    snprintf(logs_path, sizeof(logs_path), "%s/logs", directory);
    snprintf(db_path, sizeof(db_path), "%s/shortener.db", data_path);
    CHECK(mkdir(data_path, 0700) == 0);
    CHECK(mkdir(logs_path, 0700) == 0);

    sqlite3 *legacy_db = NULL;
    CHECK(sqlite3_open(db_path, &legacy_db) == SQLITE_OK);
    CHECK(sqlite3_exec(legacy_db,
                       "CREATE TABLE links (id INTEGER PRIMARY KEY AUTOINCREMENT, slug TEXT UNIQUE NOT NULL, "
                       "url TEXT NOT NULL, created_at DATETIME DEFAULT CURRENT_TIMESTAMP, expires_at DATETIME, password TEXT);"
                       "CREATE TABLE visits (id INTEGER PRIMARY KEY AUTOINCREMENT, slug TEXT NOT NULL, ip TEXT, user_agent TEXT, timestamp DATETIME DEFAULT CURRENT_TIMESTAMP);"
                       "INSERT INTO links (slug, url, password) VALUES ('legacy', 'https://example.test/legacy', 'old-password');"
                       "CREATE TABLE rate_limit (id INTEGER PRIMARY KEY, ip TEXT, timestamp DATETIME);"
                       "INSERT INTO visits (slug, ip, user_agent) VALUES ('legacy', '198.51.100.10', 'legacy-agent');",
                       NULL, NULL, NULL) == SQLITE_OK);
    CHECK(sqlite3_close(legacy_db) == SQLITE_OK);

    CHECK(chdir(directory) == 0);
    CHECK(init_db("data/shortener.db", "test-analytics-hmac-key") == 0);

    char target[2049];
    CHECK(get_link_with_password("legacy", "old-password", target, sizeof(target)) == 0);
    CHECK(strcmp(target, "https://example.test/legacy") == 0);

    sqlite3_stmt *statement = NULL;
    CHECK(sqlite3_prepare_v2(db, "SELECT password FROM links WHERE slug = 'legacy';", -1, &statement, NULL) == SQLITE_OK);
    CHECK(sqlite3_step(statement) == SQLITE_ROW);
    const unsigned char *stored_password = sqlite3_column_text(statement, 0);
    CHECK(stored_password != NULL);
    CHECK(strncmp((const char *)stored_password, "pbkdf2-sha256$600000$", 20U) == 0);
    sqlite3_finalize(statement);

    CHECK(sqlite3_prepare_v2(db, "SELECT ip, user_agent FROM visits WHERE slug = 'legacy';", -1, &statement, NULL) == SQLITE_OK);
    CHECK(sqlite3_step(statement) == SQLITE_ROW);
    const unsigned char *stored_ip = sqlite3_column_text(statement, 0);
    CHECK(stored_ip != NULL);
    CHECK(strncmp((const char *)stored_ip, "hmac-sha256:v1:", 15U) == 0);
    CHECK(sqlite3_column_type(statement, 1) == SQLITE_NULL);
    sqlite3_finalize(statement);

    CHECK(insert_link("new-link", "https://example.test/new", 0, "new-password") == 0);
    int requires_password = 0;
    CHECK(get_link("new-link", target, sizeof(target), &requires_password) == 0);
    CHECK(requires_password == 1);
    CHECK(get_link_with_password("new-link", "new-password", target, sizeof(target)) == 0);
    CHECK(get_link_with_password("new-link", "wrong-password", target, sizeof(target)) == -4);

    // Ensure inspect JSON redacts target_url when link is password-protected
    char *inspect_pwd = get_link_inspect_json("new-link");
    CHECK(inspect_pwd != NULL);
    if (inspect_pwd) {
        CHECK(strstr(inspect_pwd, "\"has_password\":true") != NULL);
        CHECK(strstr(inspect_pwd, "https://example.test/new") == NULL);
        free(inspect_pwd);
    }

    CHECK(record_visit_ex("new-link", "127.0.0.1", "desktop", "github.com") == 0);
    CHECK(record_visit_ex("new-link", "127.0.0.1", "mobile", "direct") == 0);
    int total = 0;
    int unique = 0;
    CHECK(get_stats("new-link", &total, &unique) == 0);
    CHECK(total == 2 && unique == 1);

    // Test 1-click self-destruct link (max_clicks = 1) and scheduled link
    struct link_options burn_opts = {
        .max_clicks = 1,
        .title = "One-time secret",
        .tags = "burn,security",
        .redirect_code = 302,
        .forward_query = 1
    };
    CHECK(insert_link_ex("burn-once", "https://example.test/secret-doc", &burn_opts) == 0);
    CHECK(get_link("burn-once", target, sizeof(target), &requires_password) == 0);
    CHECK(record_visit_geo("burn-once", "203.0.113.5", "desktop", "direct", "RO") == 0);
    CHECK(get_link("burn-once", target, sizeof(target), &requires_password) == -3);

    // Regression: click limits are atomic and transactions from different threads never interleave
    struct link_options race_opts = { .max_clicks = 25, .redirect_code = 302 };
    CHECK(insert_link_ex("race-link", "https://example.test/race", &race_opts) == 0);
    pthread_t racers[4];
    int wins[4] = {0};
    for (int i = 0; i < 4; i++) CHECK(pthread_create(&racers[i], NULL, race_clicks, &wins[i]) == 0);
    for (int i = 0; i < 4; i++) CHECK(pthread_join(racers[i], NULL) == 0);
    CHECK(wins[0] + wins[1] + wins[2] + wins[3] == 25);
    CHECK(get_stats("race-link", &total, &unique) == 0 && total == 25);
    CHECK(record_visit("burn-missing", "203.0.113.9") == -3);

    struct link_options sched_opts = {
        .activates_in_hours = 24,
        .title = "Future launch",
        .tags = "launch",
        .redirect_code = 302,
        .forward_query = 1
    };
    CHECK(insert_link_ex("future-link", "https://example.test/launch", &sched_opts) == 0);
    CHECK(get_link("future-link", target, sizeof(target), &requires_password) == -5);

    // Test smart device routing (mobile_url), A/B split testing, Geo-routing, custom redirect_code & idempotency key lookup
    struct link_options smart_opts = {
        .title = "Smart App Link",
        .tags = "bio-launch,mobile",
        .mobile_url = "https://m.example.test/app",
        .idempotency_key = "idem-key-2026-001",
        .alt_url = "https://example.test/variant-b",
        .alt_weight = 50,
        .redirect_code = 308,
        .geo_country = "RO",
        .geo_url = "https://ro.example.test/oferta",
        .interstitial = 1,
        .forward_query = 1
    };
    CHECK(insert_link_ex("smart-app", "https://example.test/desktop", &smart_opts) == 0);
    char idem_slug[64];
    CHECK(find_slug_by_idempotency_key("idem-key-2026-001", idem_slug, sizeof(idem_slug)) == 0);
    CHECK(strcmp(idem_slug, "smart-app") == 0);
    CHECK(find_slug_by_idempotency_key("non-existent-idem", idem_slug, sizeof(idem_slug)) == -1);
    int redir_code = 0;
    CHECK(get_link_for_visitor("smart-app", "desktop", "RO", target, sizeof(target), &requires_password, &redir_code) == 0);
    CHECK(redir_code == 308);
    CHECK(strcmp(target, "https://ro.example.test/oferta") == 0);
    CHECK(get_link_for_device_ex("smart-app", "desktop", target, sizeof(target), &requires_password, &redir_code) == 0);
    CHECK(redir_code == 308);
    CHECK(strcmp(target, "https://example.test/desktop") == 0 ||
          strcmp(target, "https://example.test/variant-b") == 0);
    CHECK(get_link_for_device("smart-app", "mobile", target, sizeof(target), &requires_password) == 0);
    CHECK(strcmp(target, "https://m.example.test/app") == 0);

    // Test Time-Window (UTC hour dayparting) routing metadata & resolution
    struct link_options daypart_opts = {
        .title = "Daypart Link",
        .tags = "launch",
        .redirect_code = 302,
        .forward_query = 1,
        .time_start_hour = 9,
        .time_end_hour = 17,
        .time_url = "https://example.test/business-hours"
    };
    CHECK(insert_link_ex("daypart-link", "https://example.test/after-hours", &daypart_opts) == 0);
    CHECK(get_link("daypart-link", target, sizeof(target), &requires_password) == 0);
    CHECK(strcmp(target, "https://example.test/business-hours") == 0 ||
          strcmp(target, "https://example.test/after-hours") == 0);

    // Interstitial safety preview flag & per-link analytics CSV export
    CHECK(is_interstitial_link("smart-app") == 1);
    CHECK(is_interstitial_link("burn-once") == 0);
    CHECK(is_interstitial_link("does-not-exist") == 0);
    char *slug_csv = export_slug_analytics_csv("burn-once");
    CHECK(slug_csv != NULL);
    if (slug_csv) {
        CHECK(strstr(slug_csv, "category,dimension,visits,unique_visitors") != NULL);
        CHECK(strstr(slug_csv, "country,RO,1,1") != NULL);
        CHECK(strstr(slug_csv, "device,desktop,1,1") != NULL);
        free(slug_csv);
    }
    CHECK(export_slug_analytics_csv("does-not-exist") == NULL);

    char *maint_json = run_db_maintenance_json();
    CHECK(maint_json != NULL);
    if (maint_json) {
        CHECK(strstr(maint_json, "\"status\":\"ok\"") != NULL);
        free(maint_json);
    }

    // Test bulk admin action, JSON snapshot backup & JSON snapshot restore
    const char *bulk_slugs[1] = { "smart-app" };
    CHECK(bulk_admin_action("disable", bulk_slugs, 1) == 1);
    CHECK(get_link("smart-app", target, sizeof(target), &requires_password) == -6);
    CHECK(bulk_admin_action("enable", bulk_slugs, 1) == 1);
    CHECK(get_link("smart-app", target, sizeof(target), &requires_password) == 0);

    char *backup_json = export_links_backup_json();
    CHECK(backup_json != NULL);
    if (backup_json) {
        CHECK(strstr(backup_json, "\"c.micutu.com-snapshot-v2\"") != NULL);
        free(backup_json);
    }

    cJSON *restore_doc = cJSON_Parse("{\"links\":[{\"slug\":\"restored-1\",\"url\":\"https://example.test/restored\",\"tags\":\"backup\"}]}");
    int restored_cnt = 0, skipped_cnt = 0;
    CHECK(import_links_backup_json(restore_doc, "https://c.micutu.com", &restored_cnt, &skipped_cnt) == 0);
    CHECK(restored_cnt == 1 && skipped_cnt == 0);
    cJSON_Delete(restore_doc);

    // Regression: a snapshot round trip keeps passwords, expiry and routing
    CHECK(insert_link("snap-locked", "https://example.test/private", 5, "s3cret") == 0);
    char *snapshot = export_links_backup_json();
    CHECK(snapshot != NULL && strstr(snapshot, "s3cret") == NULL);
    cJSON *snapshot_doc = cJSON_Parse(snapshot);
    free(snapshot);
    CHECK(delete_link("snap-locked") == 0 && delete_link("smart-app") == 0);
    CHECK(import_links_backup_json(snapshot_doc, "https://c.micutu.com", &restored_cnt, &skipped_cnt) == 0);
    CHECK(restored_cnt == 2);
    cJSON_Delete(snapshot_doc);
    CHECK(get_link("snap-locked", target, sizeof(target), &requires_password) == 0 && requires_password == 1);
    CHECK(get_link_with_password("snap-locked", "s3cret", target, sizeof(target)) == 0);
    CHECK(sqlite3_prepare_v2(db, "SELECT expires_at IS NOT NULL FROM links WHERE slug = 'snap-locked';", -1, &statement, NULL) == SQLITE_OK);
    CHECK(sqlite3_step(statement) == SQLITE_ROW && sqlite3_column_int(statement, 0) == 1);
    sqlite3_finalize(statement);
    CHECK(get_link_for_visitor("smart-app", "desktop", "RO", target, sizeof(target), &requires_password, &redir_code) == 0);
    CHECK(strcmp(target, "https://ro.example.test/oferta") == 0 && redir_code == 308);

    // Version 1 snapshots lost the hash: such links must come back disabled, never public
    cJSON *v1_doc = cJSON_Parse("{\"links\":[{\"slug\":\"v1-locked\",\"url\":\"https://example.test/p\",\"has_password\":true}]}");
    CHECK(import_links_backup_json(v1_doc, "https://c.micutu.com", &restored_cnt, &skipped_cnt) == 0 && restored_cnt == 1);
    cJSON_Delete(v1_doc);
    CHECK(get_link("v1-locked", target, sizeof(target), &requires_password) == -6);

    // Regression: ordinary tags are private, only bio- tags publish a link
    char *private_tag = get_bio_collection_json("mobile");
    CHECK(private_tag != NULL && strstr(private_tag, "smart-app") == NULL);
    free(private_tag);

    // Test Link-in-Bio collection JSON, Prometheus metrics, and System diagnostics JSON
    char *bio_json = get_bio_collection_json("launch");
    CHECK(bio_json != NULL);
    if (bio_json) {
        CHECK(strstr(bio_json, "smart-app") != NULL);
        free(bio_json);
    }

    char *prom = get_prometheus_metrics(120L);
    CHECK(prom != NULL);
    if (prom) {
        CHECK(strstr(prom, "shortener_links_total") != NULL);
        CHECK(strstr(prom, "shortener_uptime_seconds") != NULL);
        free(prom);
    }

    char *sys_json = get_system_diagnostics_json(120L);
    CHECK(sys_json != NULL);
    if (sys_json) {
        CHECK(strstr(sys_json, "\"sqlite_version\"") != NULL);
        CHECK(strstr(sys_json, "\"hardening\"") != NULL);
        free(sys_json);
    }

    // Test link editing & disable/enable toggle
    CHECK(update_link("burn-once", "https://example.test/updated-doc", "Updated title",
                      "work,updated", 48, 5, 0, NULL) == 0);
    CHECK(get_link("burn-once", target, sizeof(target), &requires_password) == -6);
    CHECK(update_link("burn-once", "https://example.test/updated-doc", "Updated title",
                      "work,updated", 48, 5, 1, NULL) == 0);
    CHECK(get_link("burn-once", target, sizeof(target), &requires_password) == 0);
    CHECK(strcmp(target, "https://example.test/updated-doc") == 0);

    // Test detailed stats, admin query filtering, and CSV export
    char *detailed = get_detailed_stats_json("burn-once", 0);
    CHECK(detailed != NULL);
    if (detailed) {
        CHECK(strstr(detailed, "\"remaining_clicks\":4") != NULL);
        free(detailed);
    }

    char *filtered = query_admin_links_json("Updated", "work", "active", 50, 0);
    CHECK(filtered != NULL);
    if (filtered) {
        CHECK(strstr(filtered, "burn-once") != NULL);
        free(filtered);
    }

    char *csv = export_links_csv();
    CHECK(csv != NULL);
    if (csv) {
        CHECK(strstr(csv, "\"burn-once\"") != NULL);
        free(csv);
    }

    // Test scoped creator tokens & security audit logs
    char raw_token[64];
    char token_actor[64];
    CHECK(create_api_token("CI Pipeline", 30, raw_token, sizeof(raw_token)) == 0);
    CHECK(verify_creator_token(raw_token, token_actor, sizeof(token_actor)) == 1);
    CHECK(strcmp(token_actor, "token:CI Pipeline") == 0);
    CHECK(verify_creator_token("csh_invalidtoken000000000000000000000000", NULL, 0) == 0);

    char *tokens_json = list_api_tokens_json();
    CHECK(tokens_json != NULL);
    if (tokens_json) {
        CHECK(strstr(tokens_json, "CI Pipeline") != NULL);
        free(tokens_json);
    }
    CHECK(revoke_api_token(1) == 0);
    CHECK(verify_creator_token(raw_token, NULL, 0) == 0);

    CHECK(record_audit_event("link.create", "admin", "burn-once", "127.0.0.1", "Created test link") == 0);
    char *audit_json = get_audit_logs_json(20);
    CHECK(audit_json != NULL);
    if (audit_json) {
        CHECK(strstr(audit_json, "link.create") != NULL);
        free(audit_json);
    }

    // Rate limits must never leave client addresses in the database
    CHECK(sqlite3_prepare_v2(db, "SELECT COUNT(*) FROM sqlite_master WHERE name = 'rate_limit';", -1, &statement, NULL) == SQLITE_OK);
    CHECK(sqlite3_step(statement) == SQLITE_ROW && sqlite3_column_int(statement, 0) == 0);
    sqlite3_finalize(statement);
    CHECK(cleanup_audit_logs() == 0);

    // Test Domain Blacklist & Forward Query
    CHECK(add_domain_blacklist("malicious.test", "Malware host") == 0);
    CHECK(add_domain_blacklist("*.sketchy.xyz", "Phishing wildcard") == 0);
    CHECK(is_domain_blacklisted("https://malicious.test/login") == 1);
    CHECK(is_domain_blacklisted("https://sub.sketchy.xyz/promo") == 1);
    CHECK(is_domain_blacklisted("https://safe.example.com") == 0);
    // Regression: scheme/host case must not bypass the blacklist, and bad URLs fail closed
    CHECK(is_domain_blacklisted("HTTPS://malicious.test/login") == 1);
    CHECK(is_domain_blacklisted("hTTp://MALICIOUS.test/login") == 1);
    CHECK(is_domain_blacklisted("https://user@malicious.test/") == 1);
    cJSON *blocked_restore = cJSON_Parse("{\"links\":[{\"slug\":\"bl-restore\",\"url\":\"HTTPS://malicious.test/x\"}]}");
    int bl_restored = 0, bl_skipped = 0;
    CHECK(import_links_backup_json(blocked_restore, "https://c.micutu.com", &bl_restored, &bl_skipped) == 0);
    CHECK(bl_restored == 0 && bl_skipped == 1);
    cJSON_Delete(blocked_restore);

    char *blacklist_json = get_domain_blacklist_json();
    CHECK(blacklist_json != NULL);
    if (blacklist_json) {
        CHECK(strstr(blacklist_json, "malicious.test") != NULL);
        CHECK(strstr(blacklist_json, "*.sketchy.xyz") != NULL);
        free(blacklist_json);
    }
    CHECK(remove_domain_blacklist("malicious.test") == 1);
    CHECK(is_domain_blacklisted("https://malicious.test/login") == 0);

    CHECK(is_forward_query_link("burn-once") == 1);

    char *vcard = get_bio_vcard("launch", "https://c.micutu.com");
    CHECK(vcard != NULL);
    if (vcard) {
        CHECK(strstr(vcard, "BEGIN:VCARD") != NULL);
        CHECK(strstr(vcard, "FN:@launch") != NULL);
        CHECK(strstr(vcard, "END:VCARD") != NULL);
        free(vcard);
    }

    char *trends = get_public_trends_json();
    CHECK(trends != NULL);
    if (trends) {
        CHECK(strstr(trends, "\"active_public_links\"") != NULL);
        CHECK(strstr(trends, "\"total_redirects\"") != NULL);
        free(trends);
    }

    CHECK(delete_link("new-link") == 0);
    CHECK(get_link("new-link", target, sizeof(target), &requires_password) == -1);

    close_db();
    CHECK(chdir(old_directory) == 0);
    cleanup_test_files(directory);

    if (failures != 0) return 1;
    puts("test_db: ok");
    return 0;
}
