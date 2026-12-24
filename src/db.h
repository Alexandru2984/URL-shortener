#ifndef DB_H
#define DB_H

#include <stddef.h>
#include <sqlite3.h>
#include <cjson/cJSON.h>

extern sqlite3 *db;

struct link_options {
    int ttl_hours;
    int max_clicks;
    int activates_in_hours;
    const char *password;
    const char *title;
    const char *tags;
    const char *mobile_url;
    const char *idempotency_key;
    const char *alt_url;
    int alt_weight;
    int redirect_code;
    const char *geo_country;
    const char *geo_url;
    int interstitial;
    int forward_query;
    int time_start_hour;
    int time_end_hour;
    const char *time_url;
    int stats_private;
    const char *manage_hash;
    const char *created_by;
};

// Partial update. Integer fields use -1 for "keep"; ttl_hours also accepts 0 for "never".
struct link_update {
    const char *url;
    int set_title;
    const char *title;
    int set_tags;
    const char *tags;
    int ttl_hours;
    int max_clicks;
    int is_active;
    int set_password;
    const char *password;
    int set_mobile_url;
    const char *mobile_url;
    int set_alt;
    const char *alt_url;
    int alt_weight;
    int set_geo;
    const char *geo_url;
    const char *geo_country;
    int interstitial;
    int stats_private;
    int locked;
};

int init_db(const char *db_path, const char *analytics_hmac_key);
int insert_link(const char *slug, const char *url, int ttl_hours, const char *password);
int insert_link_ex(const char *slug, const char *url, const struct link_options *opts);
int update_link_ex(const char *slug, const struct link_update *update);
int update_link(const char *slug, const char *new_url, const char *title,
                const char *tags, int ttl_hours, int max_clicks,
                int is_active, const char *new_password);
int find_slug_by_idempotency_key(const char *idempotency_key, char *slug_out, size_t slug_out_len);

int get_link(const char *slug, char *url_out, size_t url_out_len, int *requires_pwd);
int get_link_for_device(const char *slug, const char *device_type,
                        char *url_out, size_t url_out_len, int *requires_pwd);
int get_link_for_device_ex(const char *slug, const char *device_type,
                           char *url_out, size_t url_out_len, int *requires_pwd,
                           int *redirect_code_out);
int get_link_for_visitor(const char *slug, const char *device_type,
                         const char *country_code, char *url_out, size_t url_out_len,
                         int *requires_pwd, int *redirect_code_out);
int get_link_with_password(const char *slug, const char *password, char *url_out, size_t url_out_len);

// Visits are claimed atomically: 0 = recorded, -3 = click limit already reached, -1 = error.
int is_click_limited_link(const char *slug);
int record_visit(const char *slug, const char *ip);
int record_visit_ex(const char *slug, const char *ip,
                    const char *device_type, const char *referrer_domain);
int record_visit_geo(const char *slug, const char *ip,
                     const char *device_type, const char *referrer_domain,
                     const char *country_code);

int get_stats(const char *slug, int *total_visits, int *unique_visits);
int is_interstitial_link(const char *slug);
int is_forward_query_link(const char *slug);

// Returns a combination of the flags below, or -1 for an unknown link or an error.
#define LINK_STATS_PRIVATE 1
#define LINK_LOCKED 2   // disabled by the operator; its owner cannot switch it back on
#define LINK_PUBLIC 4   // created anonymously
int link_flags(const char *slug);
// days limits every section to a recent range; 0 keeps the defaults.
char *get_detailed_stats_json(const char *slug, int days);
char *export_slug_analytics_csv(const char *slug);
char *get_link_inspect_json(const char *slug);
char *get_bio_collection_json(const char *profile);
char *get_bio_vcard(const char *profile, const char *base_url);
char *get_public_trends_json(void);

// Observability & Prometheus metrics
char *get_prometheus_metrics(long uptime_seconds);
char *get_system_diagnostics_json(long uptime_seconds);

int delete_link(const char *slug);
int bulk_admin_action(const char *action, const char *const *slugs, int slug_count);
int cleanup_expired_links(void);
int cleanup_old_analytics(int retention_days);
int cleanup_audit_logs(void);
char *run_db_maintenance_json(void);

// Scoped creator tokens
int create_api_token(const char *name, int ttl_days,
                     char *raw_token_out, size_t raw_token_len);
int verify_creator_token(const char *raw_token, char *token_name_out, size_t name_len);
char *list_api_tokens_json(void);
int revoke_api_token(int token_id);

// Security audit logging
int record_audit_event(const char *event_type, const char *actor,
                       const char *target, const char *ip, const char *details);
char *get_audit_logs_json(int limit);

// Admin: query links as JSON string, backup/restore JSON, or export as CSV (caller must free)
char *get_all_links_json(void);
char *query_admin_links_json(const char *search, const char *tag,
                             const char *status_filter, int limit, int offset);
char *export_links_csv(void);
char *export_links_backup_json(void);
int import_links_backup_json(const cJSON *root, const char *base_url,
                             int *restored_out, int *skipped_out);

// Domain blacklist & phishing protection
int add_domain_blacklist(const char *pattern, const char *reason);
int remove_domain_blacklist(const char *pattern);
int is_domain_blacklisted(const char *url_or_domain);
char *get_domain_blacklist_json(void);

void close_db(void);

#endif
