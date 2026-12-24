#include "handlers.h"
#include "db.h"
#include "extras.h"
#include "http.h"
#include "images.h"
#include "pages.h"
#include "pow.h"
#include "ratelimit.h"
#include "threats.h"
#include "utils.h"
#include <arpa/inet.h>
#include <cjson/cJSON.h>
#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <math.h>
#include <openssl/crypto.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>

static time_t g_start_time = 0;

void handlers_init(void) {
    g_start_time = time(NULL);
}

static long get_uptime_seconds(void) {
    time_t now = time(NULL);
    return g_start_time != 0 && now >= g_start_time ? (long)(now - g_start_time) : 0L;
}

#define MAX_PASSWORD_LEN 128U
#define MAX_TITLE_LEN 160U
#define MAX_TAGS_LEN 128U
#define MAX_REQUEST_BODY 8192U
#define MAX_BULK_BODY (64U * 1024U)
#define MAX_RESTORE_BODY (8U * 1024U * 1024U)
#define MAX_TTL_HOURS 8760
#define MAX_CLICKS_LIMIT 1000000
#define MAX_NOTE_LEN 8000U
#define NOTE_ID_LEN 22U

#define CREATE_RATE_LIMIT 20
// Anonymous creation, when enabled, is limited per client and for the whole site.
#define PUBLIC_DAILY_LIMIT 50
#define PUBLIC_SITE_HOURLY_LIMIT 300
// Reports from this many networks close an anonymous link until the operator decides.
#define REPORTS_TO_PAUSE 3
#define REPORT_HOURLY_LIMIT 10
#define CHECK_RATE_LIMIT 60
#define UNLOCK_RATE_LIMIT 5
#define MANAGE_RATE_LIMIT 60
#define UNLOCK_LINK_HOURLY_LIMIT 600

struct connection_info_struct {
    char *data;
    size_t data_len;
    size_t data_cap;
    size_t body_limit;
    int body_too_large;
};

enum creator { CREATOR_DENIED, CREATOR_TOKEN, CREATOR_PUBLIC };

// A credential that was sent must be valid. Only requests without one are anonymous.
static enum creator identify_creator(struct MHD_Connection *connection,
                                     char *actor_out, size_t actor_len) {
    const char *credential = request_credential(connection);
    if (check_admin_api_key(connection)) {
        snprintf(actor_out, actor_len, "%s", "admin");
        return CREATOR_TOKEN;
    }
    if (credential) return verify_creator_token(credential, actor_out, actor_len) ? CREATOR_TOKEN : CREATOR_DENIED;
    snprintf(actor_out, actor_len, "%s", "public");
    return g_public_shorten ? CREATOR_PUBLIC : CREATOR_DENIED;
}

static int public_quota_exceeded(const char *client_ip) {
    char client[64];
    char key[96];
    rate_limit_client_key(client_ip, client, sizeof(client));
    snprintf(key, sizeof(key), "public-day:%s", client);
    return rate_limit_hit(key, PUBLIC_DAILY_LIMIT, 86400) != 0 ||
           rate_limit_hit("public-site", PUBLIC_SITE_HOURLY_LIMIT, 3600) != 0;
}

static int send_challenge(struct MHD_Connection *connection, unsigned int status, const char *error) {
    char challenge[POW_CHALLENGE_LEN];
    int bits = 0;
    if (pow_issue(challenge, sizeof(challenge), &bits) != 0) {
        return send_error(connection, MHD_HTTP_INTERNAL_SERVER_ERROR, "Could not create a challenge");
    }
    cJSON *json = cJSON_CreateObject();
    if (error) cJSON_AddStringToObject(json, "error", error);
    cJSON_AddStringToObject(json, "challenge", challenge);
    cJSON_AddNumberToObject(json, "bits", bits);
    return send_json_object(connection, status, json);
}

// Checks the solved challenge in {"pow":{"challenge":"...","solution":"..."}} and the quota.
// Returns 0 when creation may proceed; otherwise a reply has been queued.
static int admit_public_request(struct MHD_Connection *connection, const char *client_ip,
                                const cJSON *json, int *ret_out) {
    const cJSON *pow = cJSON_GetObjectItemCaseSensitive(json, "pow");
    const char *challenge = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(pow, "challenge"));
    const char *solution = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(pow, "solution"));
    if (pow_verify(challenge, solution) != 0) {
        // 428: solve the attached challenge and send the request again.
        *ret_out = send_challenge(connection, MHD_HTTP_PRECONDITION_REQUIRED, "Solve the challenge to continue");
        return -1;
    }
    if (public_quota_exceeded(client_ip)) {
        *ret_out = send_error(connection, MHD_HTTP_TOO_MANY_REQUESTS, "Daily limit reached. Try again later.");
        return -1;
    }
    return 0;
}

static int is_reserved_slug(const char *slug) {
    static const char *const reserved[] = {
        "admin", "api", "assets", "badge", "bio", "docs", "favicon.ico", "favicon.svg",
        "health", "inspect", "link-checker", "links", "manage", "manifest.json", "metrics", "n", "og",
        "openapi.json", "p", "privacy", "qr", "qr-code-generator", "report", "ro", "robots.txt",
        "rules", "secret-note", "shorten", "sitemap.xml", "stats", "trends", "unlock"
    };

    for (size_t i = 0; i < sizeof(reserved) / sizeof(reserved[0]); i++) {
        if (strcasecmp(slug, reserved[i]) == 0) return 1;
    }
    return 0;
}

static int record_request_visit(struct MHD_Connection *connection,
                                 const char *slug, const char *client_ip) {
    const char *ua = MHD_lookup_connection_value(connection, MHD_HEADER_KIND, "User-Agent");
    const char *ref = MHD_lookup_connection_value(connection, MHD_HEADER_KIND, "Referer");
    const char *cc = MHD_lookup_connection_value(connection, MHD_HEADER_KIND, "CF-IPCountry");
    if (!cc || !cc[0]) {
        cc = MHD_lookup_connection_value(connection, MHD_HEADER_KIND, "X-Country-Code");
    }

    char device[16];
    char ref_domain[128];
    classify_user_agent(ua, device, sizeof(device));
    classify_referrer(ref, g_base_url, ref_domain, sizeof(ref_domain));

    int result = record_visit_geo(slug, client_ip, device, ref_domain, cc);
    if (result == -1) {
        log_error("Could not record visit for %s", slug);
        // Losing one analytics row is acceptable; losing track of a click limit is not.
        if (!is_click_limited_link(slug)) return 0;
    }
    return result;
}

static int is_speculative_request(struct MHD_Connection *connection) {
    const char *purpose = MHD_lookup_connection_value(connection, MHD_HEADER_KIND, "Sec-Purpose");
    if (!purpose) purpose = MHD_lookup_connection_value(connection, MHD_HEADER_KIND, "Purpose");
    return purpose && strstr(purpose, "prefetch") != NULL;
}

static cJSON *parse_json_body(const struct connection_info_struct *info) {
    if (!info || !info->data || info->data_len == 0) return NULL;

    const char *parse_end = NULL;
    cJSON *json = cJSON_ParseWithLengthOpts(info->data, info->data_len, &parse_end, 0);
    if (!json || !cJSON_IsObject(json)) {
        cJSON_Delete(json);
        return NULL;
    }

    while (parse_end && (size_t)(parse_end - info->data) < info->data_len &&
           isspace((unsigned char)*parse_end)) {
        parse_end++;
    }
    if (!parse_end || (size_t)(parse_end - info->data) != info->data_len) {
        cJSON_Delete(json);
        return NULL;
    }
    return json;
}

static void add_link_urls(cJSON *json, const char *slug) {
    static const struct { const char *key; const char *format; } urls[] = {
        { "short_url", "%s/%s" }, { "qr_url", "%s/qr/%s.svg" },
        { "stats_url", "%s/stats/%s" }, { "inspect_url", "%s/inspect/%s" }
    };
    cJSON_AddStringToObject(json, "slug", slug);
    for (size_t i = 0; i < sizeof(urls) / sizeof(urls[0]); i++) {
        char url[MAX_FULL_URL_LEN];
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wformat-nonliteral"
        snprintf(url, sizeof(url), urls[i].format, g_base_url, slug);
#pragma GCC diagnostic pop
        cJSON_AddStringToObject(json, urls[i].key, url);
    }
}

static int send_link_created(struct MHD_Connection *connection, unsigned int status_code,
                             const char *slug, const char *manage_token) {
    cJSON *json = cJSON_CreateObject();
    add_link_urls(json, slug);
    cJSON_AddBoolToObject(json, "idempotent_replay", manage_token == NULL);
    if (manage_token) {
        // The token sits in the fragment, so opening the link never sends it to a server log.
        char manage_url[MAX_FULL_URL_LEN];
        snprintf(manage_url, sizeof(manage_url), "%s/manage/%s#%s", g_base_url, slug, manage_token);
        cJSON_AddStringToObject(json, "manage_token", manage_token);
        cJSON_AddStringToObject(json, "manage_url", manage_url);
    }
    return send_json_object(connection, status_code, json);
}

struct query_builder {
    char buf[1024];
    size_t len;
};

// MHD hands over decoded values, so they are encoded again before they reach the
// destination URL. Copying them raw would let "?q=a%26role%3Dadmin" add a parameter.
static int append_query_component(struct query_builder *qb, const char *text) {
    static const char hex[] = "0123456789ABCDEF";
    for (; *text; text++) {
        unsigned char c = (unsigned char)*text;
        int plain = isalnum(c) || strchr("-_.~", c) != NULL;
        if (qb->len + 4U >= sizeof(qb->buf)) return -1;
        if (plain) {
            qb->buf[qb->len++] = (char)c;
        } else {
            qb->buf[qb->len++] = '%';
            qb->buf[qb->len++] = hex[c >> 4U];
            qb->buf[qb->len++] = hex[c & 0x0fU];
        }
    }
    qb->buf[qb->len] = '\0';
    return 0;
}

static enum MHD_Result collect_incoming_query_cb(void *cls, enum MHD_ValueKind kind,
                                                 const char *key, const char *value) {
    (void)kind;
    struct query_builder *qb = (struct query_builder *)cls;
    if (!key || !key[0] || strcmp(key, "direct") == 0) return MHD_YES;

    size_t rollback = qb->len;
    int ok = 1;
    if (qb->len > 0) {
        ok = qb->len + 1U < sizeof(qb->buf);
        if (ok) qb->buf[qb->len++] = '&';
    }
    ok = ok && append_query_component(qb, key) == 0;
    if (ok && value) {
        ok = qb->len + 1U < sizeof(qb->buf);
        if (ok) qb->buf[qb->len++] = '=';
        ok = ok && append_query_component(qb, value) == 0;
    }
    if (!ok) qb->len = rollback; // drop a parameter that does not fit, never truncate it
    qb->buf[qb->len] = '\0';
    return ok ? MHD_YES : MHD_NO;
}

#define MANAGE_TOKEN_LEN 32U

struct link_request {
    struct link_options opts;
    char manage_token[MANAGE_TOKEN_LEN + 1U];
    char manage_hash[65];
    char url[MAX_URL_BUFFER];
    char geo_country[4];
};

// Reads an optional destination. Returns NULL when absent or valid, otherwise an error.
static const char *parse_destination(cJSON *json, const char *key, const char **out) {
    if (get_optional_string(json, key, MAX_URL_LEN, out) != 0) return "Destination URLs must be text under 2048 characters";
    if (!*out) return NULL;
    if (!is_safe_redirect_url(*out, g_base_url, MAX_URL_LEN)) return "Every destination must be a public HTTP or HTTPS URL";
    if (is_domain_blacklisted(*out)) return "Destination domain is blocked by security blacklist";
    if (is_threat_url(*out)) return "This destination is on a list of phishing sites";
    return NULL;
}

// The operator's blocklist stops every link. The phishing list is maintained by others and
// has false positives, so for links that already exist it stops only the anonymous ones;
// the rest are reported to the administrator (see report_threat_links).
static int is_blocked_destination(const char *slug, const char *url) {
    if (is_domain_blacklisted(url)) return 1;
    return is_threat_url(url) && (link_flags(slug) & LINK_PUBLIC) != 0;
}

// Destinations that nobody can judge from the address are not for anonymous visitors.
static const char *check_public_destination(const char *url) {
    char host[256];
    struct in_addr address;
    if (!extract_url_hostname(url, host, sizeof(host))) return "A valid public HTTP or HTTPS URL is required";
    if (is_shortener_host(host)) return "Links to other shorteners need an access token. Paste the final address instead.";
    if (strchr(host, ':') || inet_pton(AF_INET, host, &address) == 1) return "Links to a bare IP address need an access token";
    return NULL;
}

// Single validation path for POST /shorten and every item of a bulk request.
// Returns NULL on success or a message that is safe to show to the client.
static const char *parse_link_request(cJSON *json, struct link_request *out) {
    memset(out, 0, sizeof(*out));
    struct link_options *opts = &out->opts;

    const char *target = NULL;
    const char *error = parse_destination(json, "url", &target);
    if (error) return error;
    if (!target) return "A valid public HTTP or HTTPS URL is required";

    const char *utm_source = NULL;
    const char *utm_medium = NULL;
    const char *utm_campaign = NULL;
    if (get_optional_string(json, "utm_source", 64U, &utm_source) != 0 ||
        get_optional_string(json, "utm_medium", 64U, &utm_medium) != 0 ||
        get_optional_string(json, "utm_campaign", 64U, &utm_campaign) != 0 ||
        append_utm_params(target, utm_source, utm_medium, utm_campaign, out->url, sizeof(out->url)) != 0 ||
        !is_safe_redirect_url(out->url, g_base_url, MAX_URL_LEN)) {
        return "UTM parameters are invalid or make the URL too long";
    }

    if (get_optional_int_range(json, "ttl_hours", 0, MAX_TTL_HOURS, 0, &opts->ttl_hours) != 0) return "ttl_hours must be a whole number from 0 to 8760";
    if (get_optional_int_range(json, "max_clicks", 0, MAX_CLICKS_LIMIT, 0, &opts->max_clicks) != 0) return "max_clicks must be between 0 and 1000000";
    if (get_optional_int_range(json, "activates_in_hours", 0, MAX_TTL_HOURS, 0, &opts->activates_in_hours) != 0) return "activates_in_hours must be between 0 and 8760";
    if (get_optional_string(json, "password", MAX_PASSWORD_LEN, &opts->password) != 0) return "Password is too long or invalid";
    if (get_optional_string(json, "title", MAX_TITLE_LEN, &opts->title) != 0) return "Title is too long or invalid";
    if (get_optional_string(json, "tags", MAX_TAGS_LEN, &opts->tags) != 0 ||
        !is_valid_tag_list(opts->tags, MAX_TAGS_LEN)) return "Tags must be comma-separated alphanumeric labels";

    if ((error = parse_destination(json, "mobile_url", &opts->mobile_url)) != NULL ||
        (error = parse_destination(json, "alt_url", &opts->alt_url)) != NULL ||
        (error = parse_destination(json, "geo_url", &opts->geo_url)) != NULL ||
        (error = parse_destination(json, "time_url", &opts->time_url)) != NULL) return error;

    if (get_optional_int_range(json, "alt_weight", 0, 99, 0, &opts->alt_weight) != 0) return "alt_weight must be an integer between 0 and 99";
    if (get_optional_int_range(json, "redirect_code", 301, 308, 302, &opts->redirect_code) != 0 ||
        (opts->redirect_code != 301 && opts->redirect_code != 302 &&
         opts->redirect_code != 307 && opts->redirect_code != 308)) return "redirect_code must be 301, 302, 307, or 308";

    const char *country = NULL;
    if (get_optional_string(json, "geo_country", 2U, &country) != 0) return "geo_country must be a 2-letter ISO country code";
    if (country) {
        sanitize_country_code(country, out->geo_country, sizeof(out->geo_country));
        if (strcmp(out->geo_country, "XX") == 0) return "geo_country must be a valid 2-letter ISO country code";
        opts->geo_country = out->geo_country;
    }

    if (get_optional_int_range(json, "time_start_hour", -1, 23, -1, &opts->time_start_hour) != 0 ||
        get_optional_int_range(json, "time_end_hour", -1, 23, -1, &opts->time_end_hour) != 0) return "time_start_hour and time_end_hour must be UTC hours between 0 and 23";
    if (opts->time_url && (opts->time_start_hour < 0 || opts->time_end_hour < 0 ||
                           opts->time_start_hour == opts->time_end_hour)) return "time_url needs two different UTC hours (0-23)";

    opts->interstitial = json_flag(json, "interstitial", 0);
    opts->forward_query = json_flag(json, "forward_query", 1);
    opts->stats_private = json_flag(json, "stats_private", 0);
    return NULL;
}

// Anonymous links cannot use features that send different visitors to different places
// (they would hide a phishing page from reviewers) or publish entries on /bio pages.
static const char *apply_public_policy(struct link_request *request) {
    struct link_options *opts = &request->opts;
    if (opts->mobile_url || opts->alt_url || opts->geo_url || opts->time_url) return "Routing rules need an access token";
    if (opts->tags) return "Tags need an access token";
    if (opts->ttl_hours == 0) opts->ttl_hours = MAX_TTL_HOURS;
    return check_public_destination(request->url);
}

// Stores a parsed link under a custom or generated slug. Returns NULL on success;
// otherwise sets the HTTP status and returns the message.
static const char *store_link(cJSON *json, struct link_request *request, const char *actor,
                              char slug[MAX_SLUG_LEN], unsigned int *status_out) {
    const cJSON *custom = cJSON_GetObjectItemCaseSensitive(json, "custom_slug");
    int is_custom = cJSON_IsString(custom) && custom->valuestring && custom->valuestring[0] != '\0';
    *status_out = MHD_HTTP_BAD_REQUEST;
    if (is_custom) {
        if (strnlen(custom->valuestring, 129U) > 128U) return "Custom slug is too long";
        slugify(custom->valuestring, slug, (int)MAX_SLUG_LEN);
        if (!is_valid_slug(slug, MAX_SLUG_LENGTH) || is_reserved_slug(slug)) return "Custom slug is invalid or reserved";
    }

    const char *style = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(json, "slug_style"));
    int use_words = style && strcmp(style, "words") == 0;
    if (generate_random_slug(request->manage_token, MANAGE_TOKEN_LEN) != 0 ||
        hash_api_token(request->manage_token, request->manage_hash, sizeof(request->manage_hash)) != 0) {
        *status_out = MHD_HTTP_INTERNAL_SERVER_ERROR;
        return "Could not create a management key";
    }
    request->opts.manage_hash = request->manage_hash;
    request->opts.created_by = actor;

    int hashes_password = request->opts.password != NULL;
    if (hashes_password && kdf_slot_acquire() != 0) {
        *status_out = MHD_HTTP_SERVICE_UNAVAILABLE;
        return "Busy hashing passwords. Try again in a moment.";
    }
    int result = -1;
    for (int attempt = 0; attempt < (is_custom ? 1 : 5) && result != 0; attempt++) {
        if (!is_custom && (use_words ? generate_word_slug(slug, MAX_SLUG_LEN)
                                     : generate_random_slug(slug, 8U)) != 0) break;
        result = insert_link_ex(slug, request->url, &request->opts);
    }
    if (hashes_password) kdf_slot_release();
    if (result == 0) return NULL;
    *status_out = MHD_HTTP_CONFLICT;
    return is_custom ? "Custom slug already exists" : "Could not allocate a unique slug";
}

static int handle_shorten(struct MHD_Connection *connection, const char *client_ip,
                          cJSON *json) {
    char actor[96];
    enum creator creator = identify_creator(connection, actor, sizeof(actor));
    if (creator == CREATOR_DENIED) return reject_credentials(connection, client_ip, "/shorten");
    if (scoped_rate_limit("create", client_ip, CREATE_RATE_LIMIT) != 0) {
        return send_error(connection, MHD_HTTP_TOO_MANY_REQUESTS, "Rate limit exceeded");
    }

    // Keys are scoped to the credential: one token can neither probe nor replay the
    // requests of another.
    const char *idemp_header = MHD_lookup_connection_value(
        connection, MHD_HEADER_KIND, "Idempotency-Key");
    char idempotency_key[96] = {0};
    if (creator == CREATOR_TOKEN && idemp_header && idemp_header[0]) {
        if (!is_valid_idempotency_key(idemp_header, 64U)) {
            return send_error(connection, MHD_HTTP_BAD_REQUEST, "Invalid Idempotency-Key header");
        }
        char credential_hash[65];
        const char *credential = request_credential(connection);
        if (!credential || hash_api_token(credential, credential_hash, sizeof(credential_hash)) != 0) {
            return send_error(connection, MHD_HTTP_INTERNAL_SERVER_ERROR, "Could not process the Idempotency-Key");
        }
        snprintf(idempotency_key, sizeof(idempotency_key), "%.16s:%s", credential_hash, idemp_header);
        char existing_slug[MAX_SLUG_LEN];
        if (find_slug_by_idempotency_key(idempotency_key, existing_slug, sizeof(existing_slug)) == 0) {
            return send_link_created(connection, MHD_HTTP_OK, existing_slug, NULL);
        }
    }

    struct link_request request;
    const char *error = parse_link_request(json, &request);
    if (error) return send_error(connection, MHD_HTTP_BAD_REQUEST, error);
    request.opts.idempotency_key = idempotency_key;
    if (creator == CREATOR_PUBLIC) {
        int denied;
        error = apply_public_policy(&request);
        if (error) return send_error(connection, MHD_HTTP_FORBIDDEN, error);
        if (admit_public_request(connection, client_ip, json, &denied) != 0) return denied;
    }

    char slug[MAX_SLUG_LEN];
    unsigned int status = MHD_HTTP_BAD_REQUEST;
    error = store_link(json, &request, actor, slug, &status);
    if (error) return send_error(connection, status, error);

    (void)record_audit_event("link.create", actor, slug, client_ip, request.url);
    log_message("Created short link: %s (by %s)", slug, actor);
    return send_link_created(connection, MHD_HTTP_CREATED, slug, request.manage_token);
}

static int handle_bulk_shorten(struct MHD_Connection *connection, const char *client_ip,
                               cJSON *json) {
    char actor[96];
    // Bulk creation always needs a token, even when anonymous creation is enabled.
    if (identify_creator(connection, actor, sizeof(actor)) != CREATOR_TOKEN) {
        return reject_credentials(connection, client_ip, "/api/bulk/shorten");
    }
    if (scoped_rate_limit("create", client_ip, CREATE_RATE_LIMIT) != 0) {
        return send_error(connection, MHD_HTTP_TOO_MANY_REQUESTS, "Rate limit exceeded");
    }

    cJSON *items = cJSON_GetObjectItemCaseSensitive(json, "links");
    int count = cJSON_IsArray(items) ? cJSON_GetArraySize(items) : 0;
    if (count < 1 || count > 25) {
        return send_error(connection, MHD_HTTP_BAD_REQUEST, "Provide a 'links' array with 1 to 25 items");
    }

    cJSON *root = cJSON_CreateObject();
    cJSON *results = cJSON_AddArrayToObject(root, "results");
    int created = 0;
    cJSON *entry = NULL;
    // Every input gets a result in the same position, so no failure goes unnoticed.
    cJSON_ArrayForEach(entry, items) {
        struct link_request request;
        char slug[MAX_SLUG_LEN];
        unsigned int status = MHD_HTTP_BAD_REQUEST;
        const char *error = !cJSON_IsObject(entry) ? "Each link must be an object"
                                                   : parse_link_request(entry, &request);
        if (!error && request.opts.password) error = "Passwords are not supported in bulk requests";
        if (!error) error = store_link(entry, &request, actor, slug, &status);

        cJSON *item = cJSON_CreateObject();
        const char *input_url = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(entry, "url"));
        cJSON_AddStringToObject(item, "url", input_url && is_valid_text(input_url) ? input_url : "");
        if (error) {
            cJSON_AddStringToObject(item, "error", error);
        } else {
            add_link_urls(item, slug);
            cJSON_AddStringToObject(item, "manage_token", request.manage_token);
            created++;
        }
        if (!cJSON_AddItemToArray(results, item)) cJSON_Delete(item);
    }

    cJSON_AddNumberToObject(root, "created", created);
    cJSON_AddNumberToObject(root, "failed", count - created);
    char details[64];
    snprintf(details, sizeof(details), "created=%d failed=%d", created, count - created);
    (void)record_audit_event("link.bulk_create", actor, "batch", client_ip, details);
    return send_json_object(connection, created > 0 ? MHD_HTTP_CREATED : MHD_HTTP_BAD_REQUEST, root);
}

static int handle_unlock(struct MHD_Connection *connection, const char *client_ip,
                         const char *url, cJSON *json) {
    const char *slug = url + 8;
    if (!is_valid_slug(slug, MAX_SLUG_LENGTH)) {
        return send_error(connection, MHD_HTTP_BAD_REQUEST, "Invalid slug");
    }

    // Limited per client and link, per client overall, and per link across all clients.
    char scope[MAX_SLUG_LEN + 16U];
    char link_key[MAX_SLUG_LEN + 16U];
    snprintf(scope, sizeof(scope), "unlock/%s", slug);
    snprintf(link_key, sizeof(link_key), "unlock-link:%s", slug);
    if (scoped_rate_limit(scope, client_ip, UNLOCK_RATE_LIMIT) != 0 ||
        scoped_rate_limit("unlock", client_ip, UNLOCK_RATE_LIMIT * 2) != 0 ||
        rate_limit_hit(link_key, UNLOCK_LINK_HOURLY_LIMIT, 3600) != 0) {
        return send_error(connection, MHD_HTTP_TOO_MANY_REQUESTS, "Rate limit exceeded");
    }

    cJSON *password = cJSON_GetObjectItemCaseSensitive(json, "password");
    if (!cJSON_IsString(password) || !password->valuestring ||
        strnlen(password->valuestring, MAX_PASSWORD_LEN + 1U) > MAX_PASSWORD_LEN) {
        return send_error(connection, MHD_HTTP_BAD_REQUEST, "Password is invalid");
    }

    char target_url[MAX_URL_BUFFER];
    if (kdf_slot_acquire() != 0) {
        return send_error(connection, MHD_HTTP_SERVICE_UNAVAILABLE, "Busy checking passwords. Try again in a moment.");
    }
    int db_result = get_link_with_password(slug, password->valuestring,
                                           target_url, sizeof(target_url));
    kdf_slot_release();
    if (db_result == -2 || db_result == -3) return send_error(connection, MHD_HTTP_GONE, "Link expired or click limit reached");
    if (db_result == -5) return send_error(connection, MHD_HTTP_FORBIDDEN, "Link is not active yet");
    if (db_result == -6) return send_error(connection, MHD_HTTP_GONE, "Link is disabled");
    if (db_result == -4) {
        (void)record_audit_event("link.unlock_failed", "visitor", slug, client_ip, "Wrong password");
        return send_error(connection, MHD_HTTP_UNAUTHORIZED, "Wrong password");
    }
    if (db_result != 0 || !is_safe_redirect_url(target_url, g_base_url, MAX_URL_LEN)) {
        return send_error(connection, MHD_HTTP_NOT_FOUND, "Not found");
    }
    if (is_blocked_destination(slug, target_url)) {
        return send_error(connection, MHD_HTTP_FORBIDDEN, "This destination has been blocked");
    }
    if (public_link_reports(slug) >= REPORTS_TO_PAUSE) {
        return send_error(connection, MHD_HTTP_FORBIDDEN, "This link was reported and is closed until the operator has looked at it");
    }

    // Claim the click before revealing the destination so max_clicks cannot be raced
    int visit_result = record_request_visit(connection, slug, client_ip);
    if (visit_result == -3) return send_error(connection, MHD_HTTP_GONE, "Link expired or click limit reached");
    if (visit_result != 0) return send_error(connection, MHD_HTTP_SERVICE_UNAVAILABLE, "Could not open this link right now");

    cJSON *response_json = cJSON_CreateObject();
    cJSON_AddStringToObject(response_json, "url", target_url);
    return send_json_object(connection, MHD_HTTP_OK, response_json);
}

static int json_has(const cJSON *json, const char *key) {
    return cJSON_GetObjectItemCaseSensitive(json, key) != NULL;
}

// Reads the fields present in the body. Absent fields are left untouched.
static const char *parse_link_update(cJSON *json, struct link_update *out, char geo_country[4]) {
    memset(out, 0, sizeof(*out));
    const char *error = NULL;
    if ((error = parse_destination(json, "url", &out->url)) != NULL ||
        (error = parse_destination(json, "mobile_url", &out->mobile_url)) != NULL ||
        (error = parse_destination(json, "alt_url", &out->alt_url)) != NULL ||
        (error = parse_destination(json, "geo_url", &out->geo_url)) != NULL) return error;
    if (get_optional_string(json, "title", MAX_TITLE_LEN, &out->title) != 0) return "Title is too long or invalid";
    if (get_optional_string(json, "tags", MAX_TAGS_LEN, &out->tags) != 0 ||
        !is_valid_tag_list(out->tags, MAX_TAGS_LEN)) return "Tags must be comma-separated alphanumeric labels";
    if (get_optional_int_range(json, "ttl_hours", -1, MAX_TTL_HOURS, -1, &out->ttl_hours) != 0) return "ttl_hours must be a whole number from -1 to 8760";
    if (get_optional_int_range(json, "max_clicks", 0, MAX_CLICKS_LIMIT, -1, &out->max_clicks) != 0) return "max_clicks must be between 0 and 1000000";
    if (get_optional_string(json, "password", MAX_PASSWORD_LEN, &out->password) != 0) return "Password is too long or invalid";
    const cJSON *password = cJSON_GetObjectItemCaseSensitive(json, "password");
    out->set_password = password != NULL && !cJSON_IsNull(password);

    out->set_title = json_has(json, "title");
    out->set_tags = json_has(json, "tags");
    out->set_mobile_url = json_has(json, "mobile_url");
    out->set_alt = json_has(json, "alt_url");
    if (get_optional_int_range(json, "alt_weight", 0, 99, 50, &out->alt_weight) != 0) return "alt_weight must be an integer between 0 and 99";
    if (out->alt_weight == 0) out->alt_url = NULL;

    out->set_geo = json_has(json, "geo_url");
    if (out->geo_url) {
        sanitize_country_code(cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(json, "geo_country")), geo_country, 4U);
        if (strcmp(geo_country, "XX") == 0) return "geo_country must be a valid 2-letter ISO country code";
        out->geo_country = geo_country;
    }

    const cJSON *active = cJSON_GetObjectItemCaseSensitive(json, "is_active");
    if (active && !cJSON_IsBool(active) && !cJSON_IsNumber(active)) return "Invalid is_active flag";
    out->is_active = json_flag(json, "is_active", -1);
    out->interstitial = json_flag(json, "interstitial", -1);
    out->stats_private = json_flag(json, "stats_private", -1);
    out->locked = -1;
    return NULL;
}

static const char *apply_link_update(const char *slug, const struct link_update *update,
                                     unsigned int *status_out) {
    int hashes_password = update->set_password && update->password;
    if (hashes_password && kdf_slot_acquire() != 0) {
        *status_out = MHD_HTTP_SERVICE_UNAVAILABLE;
        return "Busy hashing passwords. Try again in a moment.";
    }
    int result = update_link_ex(slug, update);
    if (hashes_password) kdf_slot_release();
    *status_out = result == 0 ? MHD_HTTP_OK : MHD_HTTP_NOT_FOUND;
    return result == 0 ? NULL : "Link not found";
}

static int handle_admin_update_link(struct MHD_Connection *connection, const char *client_ip,
                                    const char *slug, cJSON *json) {
    int denied;
    if (require_admin(connection, client_ip, "restricted", &denied) != 0) return denied;
    if (!is_valid_slug(slug, MAX_SLUG_LENGTH) || is_reserved_slug(slug)) {
        return send_error(connection, MHD_HTTP_BAD_REQUEST, "Invalid slug");
    }

    struct link_update update;
    char geo_country[4];
    const char *error = parse_link_update(json, &update, geo_country);
    if (error) return send_error(connection, MHD_HTTP_BAD_REQUEST, error);
    if (!update.url) return send_error(connection, MHD_HTTP_BAD_REQUEST, "A valid public HTTP or HTTPS URL is required");

    // PUT has always replaced these fields, so a missing one still means "clear it".
    update.set_title = 1;
    update.set_tags = 1;
    if (update.max_clicks < 0) update.max_clicks = 0;
    if (update.is_active < 0) update.is_active = 1;
    update.locked = !update.is_active;

    unsigned int status = MHD_HTTP_OK;
    error = apply_link_update(slug, &update, &status);
    if (error) return send_error(connection, status, error);

    (void)record_audit_event("link.update", "admin", slug, client_ip, update.url);
    return send_json_response(connection, MHD_HTTP_OK, "{\"updated\":true}");
}

static int handle_manage(struct MHD_Connection *connection, const char *client_ip,
                         const char *slug, const char *method, cJSON *json) {
    if (!is_valid_slug(slug, MAX_SLUG_LENGTH)) return send_error(connection, MHD_HTTP_BAD_REQUEST, "Invalid slug");
    if (scoped_rate_limit("manage", client_ip, MANAGE_RATE_LIMIT) != 0) {
        return send_error(connection, MHD_HTTP_TOO_MANY_REQUESTS, "Rate limit exceeded");
    }
    if (!link_manage_check(slug, MHD_lookup_connection_value(connection, MHD_HEADER_KIND, "X-Manage-Token"))) {
        return send_error(connection, MHD_HTTP_FORBIDDEN, "This management link is not valid");
    }

    if (strcmp(method, "GET") == 0 || strcmp(method, "HEAD") == 0) {
        return send_owned_json(connection, MHD_HTTP_OK, link_manage_json(slug));
    }
    if (strcmp(method, "DELETE") == 0) {
        if (delete_link(slug) != 0) return send_error(connection, MHD_HTTP_NOT_FOUND, "Link not found");
        (void)record_audit_event("link.delete", "owner", slug, client_ip, "Deleted with management token");
        return send_json_response(connection, MHD_HTTP_OK, "{\"deleted\":true}");
    }

    struct link_update update;
    char geo_country[4];
    const char *error = parse_link_update(json, &update, geo_country);
    if (error) return send_error(connection, MHD_HTTP_BAD_REQUEST, error);
    if (json_has(json, "url") && !update.url) return send_error(connection, MHD_HTTP_BAD_REQUEST, "The destination cannot be empty");

    int flags = link_flags(slug);
    if (flags < 0) return send_error(connection, MHD_HTTP_NOT_FOUND, "Link not found");
    if (flags & LINK_LOCKED) return send_error(connection, MHD_HTTP_FORBIDDEN, "This link was disabled by the site operator");
    if (flags & LINK_PUBLIC) {
        if (update.mobile_url || update.alt_url || update.geo_url || update.tags) {
            return send_error(connection, MHD_HTTP_FORBIDDEN, "Routing rules and tags need an access token");
        }
        if (update.ttl_hours == 0) update.ttl_hours = MAX_TTL_HOURS;
        error = update.url ? check_public_destination(update.url) : NULL;
        if (error) return send_error(connection, MHD_HTTP_FORBIDDEN, error);
    }

    unsigned int status = MHD_HTTP_OK;
    error = apply_link_update(slug, &update, &status);
    if (error) return send_error(connection, status, error);
    (void)record_audit_event("link.update", "owner", slug, client_ip, update.url ? update.url : "settings");
    return send_owned_json(connection, MHD_HTTP_OK, link_manage_json(slug));
}

static int is_note_ciphertext(const char *text) {
    // Two base64url parts: the AES-GCM nonce and the ciphertext.
    static const char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    size_t nonce = strspn(text, alphabet);
    if (nonce != 16U || text[nonce] != '.') return 0;
    size_t body = strspn(text + nonce + 1U, alphabet);
    return body >= 22U && text[nonce + 1U + body] == '\0';
}

static int handle_note_create(struct MHD_Connection *connection, const char *client_ip, cJSON *json) {
    char actor[96];
    enum creator creator = identify_creator(connection, actor, sizeof(actor));
    if (creator == CREATOR_DENIED) return reject_credentials(connection, client_ip, "/api/notes");
    if (scoped_rate_limit("create", client_ip, CREATE_RATE_LIMIT) != 0) {
        return send_error(connection, MHD_HTTP_TOO_MANY_REQUESTS, "Rate limit exceeded");
    }

    const char *ciphertext = NULL;
    int ttl_hours = 24;
    if (get_optional_string(json, "ciphertext", MAX_NOTE_LEN, &ciphertext) != 0 ||
        !ciphertext || !is_note_ciphertext(ciphertext)) {
        return send_error(connection, MHD_HTTP_BAD_REQUEST, "The encrypted note is missing, malformed or too long");
    }
    if (get_optional_int_range(json, "ttl_hours", 1, 168, 24, &ttl_hours) != 0) {
        return send_error(connection, MHD_HTTP_BAD_REQUEST, "ttl_hours must be between 1 and 168");
    }
    int denied;
    if (creator == CREATOR_PUBLIC && admit_public_request(connection, client_ip, json, &denied) != 0) return denied;

    char id[NOTE_ID_LEN + 1U];
    if (generate_random_slug(id, NOTE_ID_LEN) != 0 || note_create(id, ciphertext, ttl_hours) != 0) {
        return send_error(connection, MHD_HTTP_SERVICE_UNAVAILABLE, "Could not store the note right now");
    }
    char url[MAX_FULL_URL_LEN];
    snprintf(url, sizeof(url), "%s/n/%s", g_base_url, id);
    cJSON *reply = cJSON_CreateObject();
    cJSON_AddStringToObject(reply, "id", id);
    cJSON_AddStringToObject(reply, "url", url);
    cJSON_AddNumberToObject(reply, "ttl_hours", ttl_hours);
    return send_json_object(connection, MHD_HTTP_CREATED, reply);
}

static int handle_note_open(struct MHD_Connection *connection, const char *client_ip, const char *path) {
    char id[NOTE_ID_LEN + 1U];
    if (strlen(path) != NOTE_ID_LEN + 5U || strcmp(path + NOTE_ID_LEN, "/open") != 0) {
        return send_error(connection, MHD_HTTP_NOT_FOUND, "Note not found");
    }
    memcpy(id, path, NOTE_ID_LEN);
    id[NOTE_ID_LEN] = '\0';
    if (scoped_rate_limit("note-open", client_ip, STATS_RATE_LIMIT) != 0) {
        return send_error(connection, MHD_HTTP_TOO_MANY_REQUESTS, "Rate limit exceeded");
    }
    char *ciphertext = note_take(id);
    if (!ciphertext) return send_error(connection, MHD_HTTP_GONE, "This note was already read or has expired");
    cJSON *reply = cJSON_CreateObject();
    cJSON_AddStringToObject(reply, "ciphertext", ciphertext);
    free(ciphertext);
    return send_json_object(connection, MHD_HTTP_OK, reply);
}

static int handle_report(struct MHD_Connection *connection, const char *client_ip, cJSON *json) {
    static const char *const reasons[] = { "phishing", "malware", "spam", "illegal", "other" };
    const char *slug = NULL;
    const char *reason = NULL;
    const char *details = NULL;
    if (get_optional_string(json, "slug", MAX_SLUG_LENGTH, &slug) != 0 || !slug || !is_valid_slug(slug, MAX_SLUG_LENGTH) ||
        get_optional_string(json, "reason", 16U, &reason) != 0 || !reason ||
        get_optional_string(json, "details", 500U, &details) != 0) {
        return send_error(connection, MHD_HTTP_BAD_REQUEST, "Provide a slug, a reason and at most 500 characters of details");
    }
    int known = 0;
    for (size_t i = 0; i < sizeof(reasons) / sizeof(reasons[0]); i++) known |= strcmp(reason, reasons[i]) == 0;
    if (!known) return send_error(connection, MHD_HTTP_BAD_REQUEST, "Unknown reason");

    char client[64];
    char key[96];
    rate_limit_client_key(client_ip, client, sizeof(client));
    snprintf(key, sizeof(key), "report:%s", client);
    if (rate_limit_hit(key, REPORT_HOURLY_LIMIT, 3600) != 0) {
        return send_error(connection, MHD_HTTP_TOO_MANY_REQUESTS, "Too many reports. Try again later.");
    }
    if (link_flags(slug) < 0) return send_error(connection, MHD_HTTP_NOT_FOUND, "Link not found");
    if (report_create(slug, reason, details, client) < 0) {
        return send_error(connection, MHD_HTTP_SERVICE_UNAVAILABLE, "Could not store the report");
    }
    return send_json_response(connection, MHD_HTTP_CREATED, "{\"status\":\"received\"}");
}

// The page sends only the host name: the rest of the address stays in the browser.
static int handle_check(struct MHD_Connection *connection, const char *client_ip, cJSON *json) {
    if (scoped_rate_limit("check", client_ip, CHECK_RATE_LIMIT) != 0) {
        return send_error(connection, MHD_HTTP_TOO_MANY_REQUESTS, "Rate limit exceeded");
    }
    const char *host = NULL;
    static const char allowed[] = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.:[]";
    if (get_optional_string(json, "host", 253U, &host) != 0 || !host || host[strspn(host, allowed)] != '\0') {
        return send_error(connection, MHD_HTTP_BAD_REQUEST, "Provide a host name of at most 253 characters");
    }

    char matched[256] = {0};
    int listed = is_threat_host(host, matched, sizeof(matched));
    if (!listed && is_domain_blacklisted(host)) {
        listed = 1;
        snprintf(matched, sizeof(matched), "%s", host);
    }
    cJSON *reply = cJSON_CreateObject();
    cJSON_AddStringToObject(reply, "host", host);
    cJSON_AddBoolToObject(reply, "listed", listed);
    if (listed) cJSON_AddStringToObject(reply, "matched", matched);
    else cJSON_AddNullToObject(reply, "matched");
    cJSON_AddBoolToObject(reply, "shortener", is_shortener_host(host));
    cJSON_AddNumberToObject(reply, "known_sites", (double)threats_count());
    char updated[32];
    time_t updated_at = threats_updated_at();
    struct tm utc;
    if (threats_count() > 0 && gmtime_r(&updated_at, &utc) &&
        strftime(updated, sizeof(updated), "%Y-%m-%dT%H:%M:%SZ", &utc) > 0) {
        cJSON_AddStringToObject(reply, "list_updated_at", updated);
    } else {
        cJSON_AddNullToObject(reply, "list_updated_at");
    }
    return send_json_object(connection, MHD_HTTP_OK, reply);
}

static int parse_id(const char *text, int *id_out) {
    char *end = NULL;
    errno = 0;
    long value = strtol(text, &end, 10);
    if (errno != 0 || end == text || *end != '\0' || value < 1 || value > INT_MAX) return -1;
    *id_out = (int)value;
    return 0;
}

static int handle_admin_report(struct MHD_Connection *connection, const char *client_ip,
                               const char *id_text, const cJSON *json) {
    int denied;
    if (require_admin(connection, client_ip, "reports", &denied) != 0) return denied;
    const char *action = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(json, "action"));
    int id = 0;
    if (parse_id(id_text, &id) != 0 || !action ||
        (strcmp(action, "disable") != 0 && strcmp(action, "dismiss") != 0)) {
        return send_error(connection, MHD_HTTP_BAD_REQUEST, "action must be disable or dismiss");
    }
    if (report_resolve(id, strcmp(action, "disable") == 0) != 0) {
        return send_error(connection, MHD_HTTP_NOT_FOUND, "Open report not found");
    }
    (void)record_audit_event("report.resolve", "admin", id_text, client_ip, action);
    return send_json_response(connection, MHD_HTTP_OK, "{\"status\":\"ok\"}");
}

// GET /api/slug?value=My+Name tells the form whether a custom name is free.
static int handle_slug_check(struct MHD_Connection *connection, const char *client_ip) {
    if (scoped_rate_limit("slug", client_ip, STATS_RATE_LIMIT) != 0) {
        return send_error(connection, MHD_HTTP_TOO_MANY_REQUESTS, "Rate limit exceeded");
    }
    const char *value = MHD_lookup_connection_value(connection, MHD_GET_ARGUMENT_KIND, "value");
    char slug[MAX_SLUG_LEN] = {0};
    if (value && strnlen(value, 129U) <= 128U) slugify(value, slug, (int)MAX_SLUG_LEN);
    int valid = is_valid_slug(slug, MAX_SLUG_LENGTH) && !is_reserved_slug(slug);
    cJSON *reply = cJSON_CreateObject();
    cJSON_AddStringToObject(reply, "slug", slug);
    cJSON_AddBoolToObject(reply, "available", valid && link_flags(slug) < 0);
    return send_json_object(connection, MHD_HTTP_OK, reply);
}

static int handle_admin_create_token(struct MHD_Connection *connection, const char *client_ip,
                                     cJSON *json) {
    int denied;
    if (require_admin(connection, client_ip, "restricted", &denied) != 0) return denied;

    const char *name = NULL;
    int ttl_days = 0;
    if (get_optional_string(json, "name", 64U, &name) != 0 || !name ||
        get_optional_int_range(json, "ttl_days", 0, 3650, 0, &ttl_days) != 0) {
        return send_error(connection, MHD_HTTP_BAD_REQUEST, "Valid token name and optional ttl_days required");
    }

    char raw_token[64];
    if (create_api_token(name, ttl_days, raw_token, sizeof(raw_token)) != 0) {
        return send_error(connection, MHD_HTTP_INTERNAL_SERVER_ERROR, "Could not create token");
    }

    cJSON *res = cJSON_CreateObject();
    if (!res || !cJSON_AddStringToObject(res, "name", name) ||
        !cJSON_AddStringToObject(res, "token", raw_token)) {
        cJSON_Delete(res);
        OPENSSL_cleanse(raw_token, sizeof(raw_token));
        return send_error(connection, MHD_HTTP_INTERNAL_SERVER_ERROR, "Memory error");
    }
    OPENSSL_cleanse(raw_token, sizeof(raw_token));
    char *text = cJSON_PrintUnformatted(res);
    cJSON_Delete(res);
    if (!text) return send_error(connection, MHD_HTTP_INTERNAL_SERVER_ERROR, "Memory error");

    (void)record_audit_event("token.create", "admin", name, client_ip, "Created scoped creator token");
    int ret = send_json_response(connection, MHD_HTTP_CREATED, text);
    free(text);
    return ret;
}

static int handle_admin_cleanup(struct MHD_Connection *connection, const char *client_ip) {
    int denied;
    if (require_admin(connection, client_ip, "restricted", &denied) != 0) return denied;

    int expired = cleanup_expired_links();
    if (expired < 0) expired = 0;

    char buf[64];
    snprintf(buf, sizeof(buf), "{\"expired_removed\":%d}", expired);
    (void)record_audit_event("admin.cleanup", "admin", NULL, client_ip, buf);
    return send_json_response(connection, MHD_HTTP_OK, buf);
}

static int handle_admin_bulk_action(struct MHD_Connection *connection, const char *client_ip,
                                    cJSON *json) {
    int denied;
    if (require_admin(connection, client_ip, "restricted", &denied) != 0) return denied;

    const char *action = NULL;
    if (get_optional_string(json, "action", 16U, &action) != 0 || !action) {
        return send_error(connection, MHD_HTTP_BAD_REQUEST, "action must be enable, disable, or delete");
    }

    cJSON *slugs_arr = cJSON_GetObjectItemCaseSensitive(json, "slugs");
    int count = cJSON_IsArray(slugs_arr) ? cJSON_GetArraySize(slugs_arr) : 0;
    if (count < 1 || count > 50) {
        return send_error(connection, MHD_HTTP_BAD_REQUEST, "Provide a 'slugs' array with 1 to 50 items");
    }

    const char *slug_list[50];
    int valid_count = 0;
    cJSON *item = NULL;
    cJSON_ArrayForEach(item, slugs_arr) {
        if (cJSON_IsString(item) && item->valuestring &&
            is_valid_slug(item->valuestring, MAX_SLUG_LENGTH)) {
            slug_list[valid_count++] = item->valuestring;
        }
    }
    if (valid_count == 0) {
        return send_error(connection, MHD_HTTP_BAD_REQUEST, "No valid slugs provided");
    }

    int affected = bulk_admin_action(action, slug_list, valid_count);
    if (affected < 0) {
        return send_error(connection, MHD_HTTP_BAD_REQUEST, "Invalid bulk action");
    }

    char out[96];
    snprintf(out, sizeof(out), "{\"status\":\"ok\",\"action\":\"%s\",\"affected\":%d}", action, affected);
    (void)record_audit_event("link.bulk_action", "admin", action, client_ip, out);
    return send_json_response(connection, MHD_HTTP_OK, out);
}

static int handle_admin_restore(struct MHD_Connection *connection, const char *client_ip,
                                const cJSON *json) {
    int denied;
    if (require_admin(connection, client_ip, "restricted", &denied) != 0) return denied;

    int restored = 0;
    int skipped = 0;
    if (import_links_backup_json(json, g_base_url, &restored, &skipped) != 0) {
        return send_error(connection, MHD_HTTP_BAD_REQUEST, "Invalid backup snapshot JSON");
    }

    char out[128];
    snprintf(out, sizeof(out), "{\"status\":\"ok\",\"restored\":%d,\"skipped\":%d}", restored, skipped);
    (void)record_audit_event("admin.restore_json", "admin", NULL, client_ip, out);
    return send_json_response(connection, MHD_HTTP_OK, out);
}

static int handle_admin_maintenance(struct MHD_Connection *connection, const char *client_ip) {
    int denied;
    if (require_admin(connection, client_ip, "restricted", &denied) != 0) return denied;

    char *report = run_db_maintenance_json();
    if (!report) {
        return send_error(connection, MHD_HTTP_INTERNAL_SERVER_ERROR, "Database maintenance failed");
    }
    (void)record_audit_event("admin.maintenance", "admin", NULL, client_ip, "Optimized SQLite & WAL checkpoint");
    int ret = send_json_response(connection, MHD_HTTP_OK, report);
    free(report);
    return ret;
}

static int handle_admin_add_blacklist(struct MHD_Connection *connection,
                                      const char *client_ip, const cJSON *json) {
    int denied;
    if (require_admin(connection, client_ip, "restricted", &denied) != 0) return denied;
    const cJSON *pattern = cJSON_GetObjectItemCaseSensitive(json, "pattern");
    const cJSON *reason = cJSON_GetObjectItemCaseSensitive(json, "reason");
    if (!cJSON_IsString(pattern) || !pattern->valuestring || !pattern->valuestring[0]) {
        return send_error(connection, MHD_HTTP_BAD_REQUEST, "Missing or invalid domain pattern");
    }
    const char *r_str = (reason && cJSON_IsString(reason)) ? reason->valuestring : "";
    if (add_domain_blacklist(pattern->valuestring, r_str) != 0) {
        return send_error(connection, MHD_HTTP_BAD_REQUEST, "Could not add domain pattern to blacklist");
    }
    (void)record_audit_event("blacklist.added", "admin", pattern->valuestring, client_ip, r_str);
    return send_json_response(connection, MHD_HTTP_CREATED, "{\"status\":\"added\"}");
}

// Statistics of a private link are visible to its owner and to the administrator only.
static int may_view_stats(struct MHD_Connection *connection, const char *slug) {
    int flags = link_flags(slug);
    if (flags >= 0 && !(flags & LINK_STATS_PRIVATE)) return 1;
    return link_manage_check(slug, MHD_lookup_connection_value(connection, MHD_HEADER_KIND, "X-Manage-Token")) ||
           check_admin_api_key(connection);
}

static int handle_stats_api(struct MHD_Connection *connection, const char *path, const char *client_ip) {
    static const char csv_suffix[] = "/export.csv";
    char slug[MAX_SLUG_LEN];
    size_t len = strcspn(path, "/");
    int is_csv = strcmp(path + len, csv_suffix) == 0;
    if (len >= sizeof(slug) || (path[len] != '\0' && !is_csv)) {
        return send_error(connection, MHD_HTTP_BAD_REQUEST, "Invalid slug");
    }
    memcpy(slug, path, len);
    slug[len] = '\0';
    if (!is_valid_slug(slug, MAX_SLUG_LENGTH)) return send_error(connection, MHD_HTTP_BAD_REQUEST, "Invalid slug");
    if (scoped_rate_limit("read", client_ip, STATS_RATE_LIMIT) != 0) {
        return send_error(connection, MHD_HTTP_TOO_MANY_REQUESTS, "Rate limit exceeded");
    }
    if (link_flags(slug) < 0) return send_error(connection, MHD_HTTP_NOT_FOUND, "Link not found");
    if (!may_view_stats(connection, slug)) return send_error(connection, MHD_HTTP_FORBIDDEN, "The owner keeps these statistics private");

    if (is_csv) {
        char disposition[96];
        snprintf(disposition, sizeof(disposition), "attachment; filename=\"analytics-%s.csv\"", slug);
        return send_owned(connection, MHD_HTTP_OK, export_slug_analytics_csv(slug), "text/csv; charset=utf-8", disposition);
    }
    int days = 0;
    const char *range = MHD_lookup_connection_value(connection, MHD_GET_ARGUMENT_KIND, "days");
    if (range && (parse_id(range, &days) != 0 || days > 365)) {
        return send_error(connection, MHD_HTTP_BAD_REQUEST, "days must be between 1 and 365");
    }
    return send_owned_json(connection, MHD_HTTP_OK, get_detailed_stats_json(slug, days));
}

static int handle_admin_get(struct MHD_Connection *connection, const char *url, const char *client_ip) {
    int denied;
    if (require_admin(connection, client_ip, url, &denied) != 0) return denied;

    if (strcmp(url, "/api/admin/links") == 0) {
        const char *q = MHD_lookup_connection_value(connection, MHD_GET_ARGUMENT_KIND, "q");
        const char *tag = MHD_lookup_connection_value(connection, MHD_GET_ARGUMENT_KIND, "tag");
        const char *status = MHD_lookup_connection_value(connection, MHD_GET_ARGUMENT_KIND, "status");
        return send_owned_json(connection, MHD_HTTP_OK, query_admin_links_json(q, tag, status, 1000, 0));
    }
    if (strcmp(url, "/api/admin/export.csv") == 0) {
        (void)record_audit_event("admin.export_csv", "admin", NULL, client_ip, "Exported links CSV");
        return send_owned(connection, MHD_HTTP_OK, export_links_csv(), "text/csv; charset=utf-8",
                          "attachment; filename=\"shortener-links.csv\"");
    }
    if (strcmp(url, "/api/admin/backup.json") == 0) {
        (void)record_audit_event("admin.backup_json", "admin", NULL, client_ip, "Exported JSON snapshot backup");
        return send_owned(connection, MHD_HTTP_OK, export_links_backup_json(), "application/json; charset=utf-8",
                          "attachment; filename=\"shortener-backup.json\"");
    }
    if (strcmp(url, "/api/admin/tokens") == 0) return send_owned_json(connection, MHD_HTTP_OK, list_api_tokens_json());
    if (strcmp(url, "/api/admin/audit") == 0) return send_owned_json(connection, MHD_HTTP_OK, get_audit_logs_json(100));
    if (strcmp(url, "/api/admin/system") == 0) return send_owned_json(connection, MHD_HTTP_OK, get_system_diagnostics_json(get_uptime_seconds()));
    if (strcmp(url, "/api/admin/blacklist") == 0) return send_owned_json(connection, MHD_HTTP_OK, get_domain_blacklist_json());
    if (strcmp(url, "/api/admin/reports") == 0) return send_owned_json(connection, MHD_HTTP_OK, reports_list_json());
    if (strcmp(url, "/metrics") == 0) {
        return send_owned(connection, MHD_HTTP_OK, get_prometheus_metrics(get_uptime_seconds()),
                          "text/plain; version=0.0.4; charset=utf-8", NULL);
    }
    return send_error(connection, MHD_HTTP_NOT_FOUND, "Endpoint not found");
}

static int handle_api_get(struct MHD_Connection *connection, const char *url, const char *client_ip) {
    if (strncmp(url, "/api/admin/", 11) == 0) return handle_admin_get(connection, url, client_ip);
    if (strncmp(url, "/api/stats/", 11) == 0) return handle_stats_api(connection, url + 11, client_ip);
    if (strncmp(url, "/api/manage/", 12) == 0) return handle_manage(connection, client_ip, url + 12, "GET", NULL);
    if (strcmp(url, "/api/slug") == 0) return handle_slug_check(connection, client_ip);

    if (scoped_rate_limit("read", client_ip, STATS_RATE_LIMIT) != 0) {
        return send_error(connection, MHD_HTTP_TOO_MANY_REQUESTS, "Rate limit exceeded");
    }
    if (strcmp(url, "/api/challenge") == 0) return send_challenge(connection, MHD_HTTP_OK, NULL);
    if (strcmp(url, "/api/trends") == 0) return send_owned_json(connection, MHD_HTTP_OK, get_public_trends_json());
    if (strncmp(url, "/api/bio/", 9) == 0) {
        if (!is_valid_slug(url + 9, 24U)) return send_error(connection, MHD_HTTP_BAD_REQUEST, "Invalid profile handle");
        return send_owned_json(connection, MHD_HTTP_OK, get_bio_collection_json(url + 9));
    }
    if (strncmp(url, "/api/inspect/", 13) == 0) {
        if (!is_valid_slug(url + 13, MAX_SLUG_LENGTH)) return send_error(connection, MHD_HTTP_BAD_REQUEST, "Invalid slug");
        char *json = get_link_inspect_json(url + 13);
        if (!json) return send_error(connection, MHD_HTTP_NOT_FOUND, "Link not found");
        return send_owned_json(connection, MHD_HTTP_OK, json);
    }
    return send_error(connection, MHD_HTTP_NOT_FOUND, "Endpoint not found");
}

// "?direct=1" is added by the button on our own preview page. Browsers say where a request
// comes from, so sharing an address that already contains it does not skip the page.
static int is_confirmed_visit(struct MHD_Connection *connection) {
    const char *direct = MHD_lookup_connection_value(connection, MHD_GET_ARGUMENT_KIND, "direct");
    const char *site = MHD_lookup_connection_value(connection, MHD_HEADER_KIND, "Sec-Fetch-Site");
    return direct && strcmp(direct, "1") == 0 && (!site || strcmp(site, "same-origin") == 0);
}

static int handle_redirect(struct MHD_Connection *connection, const char *slug,
                           const char *client_ip, int is_head) {
    char target_url[MAX_URL_BUFFER];
    int requires_password = 0;
    int redirect_code = MHD_HTTP_FOUND;
    const char *user_agent = MHD_lookup_connection_value(connection, MHD_HEADER_KIND, "User-Agent");
    const char *country = MHD_lookup_connection_value(connection, MHD_HEADER_KIND, "CF-IPCountry");
    if (!country || !country[0]) country = MHD_lookup_connection_value(connection, MHD_HEADER_KIND, "X-Country-Code");
    char device[16];
    classify_user_agent(user_agent, device, sizeof(device));

    switch (get_link_for_visitor(slug, device, country, target_url, sizeof(target_url),
                                 &requires_password, &redirect_code)) {
        case 0: break;
        case -2:
        case -3: return page_error(connection, MHD_HTTP_GONE, "This link has expired", "It passed its end date or used up all its clicks.");
        case -5: return page_error(connection, MHD_HTTP_FORBIDDEN, "Not open yet", "This link is scheduled and will start working later.");
        case -6: return page_error(connection, MHD_HTTP_GONE, "This link is switched off", "Its owner or the site operator has disabled it.");
        default: return page_error(connection, MHD_HTTP_NOT_FOUND, "Nothing at this address", "This short link does not exist. Check it for typos.");
    }

    if (requires_password) return page_password(connection, slug);
    if (!is_safe_redirect_url(target_url, g_base_url, MAX_URL_LEN)) {
        log_error("Refused redirect for unsafe stored URL on slug %s", slug);
        return page_error(connection, MHD_HTTP_INTERNAL_SERVER_ERROR, "This link cannot be opened", "Its destination did not pass the safety checks.");
    }
    if (is_blocked_destination(slug, target_url)) {
        return page_error(connection, MHD_HTTP_FORBIDDEN, "Destination blocked", "This link leads to a site that was flagged as unsafe.");
    }
    int reports = public_link_reports(slug);
    if (reports >= REPORTS_TO_PAUSE) {
        return page_error(connection, MHD_HTTP_FORBIDDEN, "This link is paused", "Several people reported it. It stays closed until the operator has looked at it.");
    }
    if (is_social_crawler(user_agent)) return page_link(connection, slug, client_ip, LINK_PAGE_PREVIEW);

    // The preview page shows the destination first; the visit counts once confirmed.
    if ((reports > 0 || is_interstitial_link(slug)) && !is_confirmed_visit(connection)) {
        return page_link(connection, slug, client_ip, LINK_PAGE_INTERSTITIAL);
    }

    if (is_forward_query_link(slug)) {
        struct query_builder query = {0};
        (void)MHD_get_connection_values(connection, MHD_GET_ARGUMENT_KIND, collect_incoming_query_cb, &query);
        char merged_url[MAX_URL_BUFFER];
        if (query.len > 0 && merge_query_string_into_url(target_url, query.buf, merged_url, sizeof(merged_url)) == 0 &&
            is_safe_redirect_url(merged_url, g_base_url, MAX_URL_LEN)) {
            snprintf(target_url, sizeof(target_url), "%s", merged_url);
        }
    }

    // HEAD requests and browser prefetches are not visits. They must not use up a
    // click, and a limited link does not reveal its destination to them either.
    if (is_head || is_speculative_request(connection)) {
        if (is_click_limited_link(slug)) {
            return send_empty_response(connection, is_head ? MHD_HTTP_OK : MHD_HTTP_SERVICE_UNAVAILABLE);
        }
    } else {
        int visit_result = record_request_visit(connection, slug, client_ip);
        if (visit_result == -3) {
            return page_error(connection, MHD_HTTP_GONE, "This link has expired", "It passed its end date or used up all its clicks.");
        }
        if (visit_result != 0) {
            return page_error(connection, MHD_HTTP_SERVICE_UNAVAILABLE, "Try again in a moment", "This link could not be opened right now.");
        }
        log_message("Redirected short link: %s", slug);
    }
    return send_redirect(connection, (unsigned int)redirect_code, target_url);
}

static int handle_get(struct MHD_Connection *connection, const char *url, const char *client_ip,
                      int is_head) {
    if (strcmp(url, "/health") == 0) return send_json_response(connection, MHD_HTTP_OK, "{\"status\":\"ok\"}");
    if (strncmp(url, "/api/", 5) == 0) return handle_api_get(connection, url, client_ip);
    if (strcmp(url, "/metrics") == 0) return handle_admin_get(connection, url, client_ip);

    int ret = MHD_NO;
    if (page_static(connection, url, &ret)) return ret;
    if (strcmp(url, "/ro") == 0 || strncmp(url, "/ro/", 4) == 0) return page_romanian(connection, url, client_ip);
    if (image_route(connection, url, client_ip, &ret)) return ret;
    if (strncmp(url, "/bio/", 5) == 0) return page_bio(connection, url + 5, client_ip);
    if (strncmp(url, "/p/", 3) == 0) return page_link(connection, url + 3, client_ip, LINK_PAGE_PREVIEW);
    if (strncmp(url, "/inspect/", 9) == 0) return page_link(connection, url + 9, client_ip, LINK_PAGE_INSPECT);
    if (strncmp(url, "/stats/", 7) == 0) return page_stats(connection, url + 7, client_ip);
    if (strncmp(url, "/manage/", 8) == 0) return page_manage(connection, url + 8);
    if (strncmp(url, "/n/", 3) == 0) return page_note(connection, url + 3);

    // A trailing "+" shows where a link goes without opening it.
    char slug[MAX_SLUG_LEN + 1U];
    size_t len = strnlen(url + 1, sizeof(slug));
    if (len == 0 || len >= sizeof(slug)) len = 0;
    memcpy(slug, url + 1, len);
    slug[len] = '\0';
    int wants_preview = len > 1U && slug[len - 1U] == '+';
    if (wants_preview) slug[len - 1U] = '\0';
    if (!is_valid_slug(slug, MAX_SLUG_LENGTH)) {
        return page_error(connection, MHD_HTTP_NOT_FOUND, "Nothing at this address", "This page or short link does not exist. Check it for typos.");
    }
    if (wants_preview) return page_link(connection, slug, client_ip, LINK_PAGE_INSPECT);
    return handle_redirect(connection, slug, client_ip, is_head);
}

static int handle_delete(struct MHD_Connection *connection, const char *url, const char *client_ip) {
    if (strncmp(url, "/api/manage/", 12) == 0) return handle_manage(connection, client_ip, url + 12, "DELETE", NULL);

    int denied;
    if (require_admin(connection, client_ip, "delete", &denied) != 0) return denied;

    if (strncmp(url, "/api/admin/tokens/", 18) == 0) {
        int token_id = 0;
        if (parse_id(url + 18, &token_id) != 0) return send_error(connection, MHD_HTTP_BAD_REQUEST, "Invalid token ID");
        if (revoke_api_token(token_id) != 0) return send_error(connection, MHD_HTTP_NOT_FOUND, "Token not found");
        (void)record_audit_event("token.revoke", "admin", url + 18, client_ip, "Revoked scoped creator token");
        return send_json_response(connection, MHD_HTTP_OK, "{\"revoked\":true}");
    }
    if (strncmp(url, "/api/admin/blacklist/", 21) == 0) {
        const char *pattern = url + 21;
        if (!pattern[0]) return send_error(connection, MHD_HTTP_BAD_REQUEST, "Missing pattern");
        if (remove_domain_blacklist(pattern) < 0) return send_error(connection, MHD_HTTP_BAD_REQUEST, "Invalid pattern");
        (void)record_audit_event("blacklist.removed", "admin", pattern, client_ip, "Pattern unblocked");
        return send_json_response(connection, MHD_HTTP_OK, "{\"status\":\"removed\"}");
    }

    const char *slug = url + 1;
    if (!is_valid_slug(slug, MAX_SLUG_LENGTH)) return send_error(connection, MHD_HTTP_BAD_REQUEST, "Invalid slug");
    if (delete_link(slug) != 0) return send_error(connection, MHD_HTTP_NOT_FOUND, "Slug not found");
    (void)record_audit_event("link.delete", "admin", slug, client_ip, "Deleted link");
    log_message("Deleted short link: %s", slug);
    return send_json_response(connection, MHD_HTTP_OK, "{\"deleted\":true}");
}

static int handle_write(struct MHD_Connection *connection, const char *method, const char *url,
                        const char *client_ip, cJSON *json) {
    if (strcmp(method, "PATCH") == 0) {
        if (strncmp(url, "/api/manage/", 12) == 0) return handle_manage(connection, client_ip, url + 12, method, json);
        return send_error(connection, MHD_HTTP_NOT_FOUND, "Endpoint not found");
    }
    if (strncmp(url, "/api/admin/links/", 17) == 0) return handle_admin_update_link(connection, client_ip, url + 17, json);
    if (strcmp(method, "POST") != 0) return send_error(connection, MHD_HTTP_NOT_FOUND, "Endpoint not found");

    if (strcmp(url, "/shorten") == 0) return handle_shorten(connection, client_ip, json);
    if (strcmp(url, "/api/bulk/shorten") == 0) return handle_bulk_shorten(connection, client_ip, json);
    if (strncmp(url, "/unlock/", 8) == 0) return handle_unlock(connection, client_ip, url, json);
    if (strcmp(url, "/api/notes") == 0) return handle_note_create(connection, client_ip, json);
    if (strncmp(url, "/api/notes/", 11) == 0) return handle_note_open(connection, client_ip, url + 11);
    if (strcmp(url, "/api/report") == 0) return handle_report(connection, client_ip, json);
    if (strcmp(url, "/api/check") == 0) return handle_check(connection, client_ip, json);
    if (strcmp(url, "/api/qr") == 0) return image_custom_qr(connection, client_ip, json);
    if (strcmp(url, "/api/admin/tokens") == 0) return handle_admin_create_token(connection, client_ip, json);
    if (strcmp(url, "/api/admin/cleanup") == 0) return handle_admin_cleanup(connection, client_ip);
    if (strcmp(url, "/api/admin/bulk-action") == 0) return handle_admin_bulk_action(connection, client_ip, json);
    if (strcmp(url, "/api/admin/restore") == 0) return handle_admin_restore(connection, client_ip, json);
    if (strcmp(url, "/api/admin/maintenance") == 0) return handle_admin_maintenance(connection, client_ip);
    if (strcmp(url, "/api/admin/blacklist") == 0) return handle_admin_add_blacklist(connection, client_ip, json);
    if (strncmp(url, "/api/admin/reports/", 19) == 0) return handle_admin_report(connection, client_ip, url + 19, json);
    return send_error(connection, MHD_HTTP_NOT_FOUND, "Endpoint not found");
}

// Large bodies are accepted only on the routes that need them, and a snapshot upload
// only after the admin key in the headers has been verified.
static size_t body_limit_for(struct MHD_Connection *connection, const char *url) {
    if (strcmp(url, "/api/admin/restore") == 0 && check_admin_api_key(connection)) return MAX_RESTORE_BODY;
    if (strcmp(url, "/api/bulk/shorten") == 0) return MAX_BULK_BODY;
    return MAX_REQUEST_BODY;
}

// Stores one received chunk. The buffer grows geometrically, so large snapshots do not
// cost one copy per chunk. Returns -1 when memory runs out.
static int append_body(struct connection_info_struct *info, const char *data, size_t len) {
    if (info->body_too_large || len > info->body_limit - info->data_len) {
        info->body_too_large = 1;
        return 0;
    }
    if (info->data_len + len + 1U > info->data_cap) {
        size_t cap = info->data_cap ? info->data_cap * 2U : 4096U;
        while (cap < info->data_len + len + 1U) cap *= 2U;
        char *grown = malloc(cap);
        if (!grown) return -1;
        if (info->data) {
            memcpy(grown, info->data, info->data_len);
            OPENSSL_cleanse(info->data, info->data_len); // bodies may hold passwords
            free(info->data);
        }
        info->data = grown;
        info->data_cap = cap;
    }
    memcpy(info->data + info->data_len, data, len);
    info->data_len += len;
    info->data[info->data_len] = '\0';
    return 0;
}

static int dispatch(struct MHD_Connection *connection, const char *url, const char *method,
                    const struct connection_info_struct *info) {
    char client_ip[INET6_ADDRSTRLEN];
    get_client_ip(connection, client_ip, (socklen_t)sizeof(client_ip));

    if (strcmp(method, "GET") == 0 || strcmp(method, "HEAD") == 0) {
        return handle_get(connection, url, client_ip, method[0] == 'H');
    }
    if (strcmp(method, "DELETE") == 0) return handle_delete(connection, url, client_ip);
    if (strcmp(method, "OPTIONS") == 0) return send_empty_response(connection, MHD_HTTP_NO_CONTENT);
    if (strcmp(method, "POST") != 0 && strcmp(method, "PUT") != 0 && strcmp(method, "PATCH") != 0) {
        return send_error(connection, MHD_HTTP_METHOD_NOT_ALLOWED, "Method not allowed");
    }

    if (info->body_too_large) return send_error(connection, MHD_HTTP_CONTENT_TOO_LARGE, "Payload too large");
    if (!is_json_content_type(connection)) {
        return send_error(connection, MHD_HTTP_UNSUPPORTED_MEDIA_TYPE, "Content-Type must be application/json");
    }
    cJSON *json = parse_json_body(info);
    if (!json) return send_error(connection, MHD_HTTP_BAD_REQUEST, "Invalid JSON object");
    int ret = handle_write(connection, method, url, client_ip, json);
    cJSON_Delete(json);
    return ret;
}

enum MHD_Result handle_request(void *cls, struct MHD_Connection *connection,
                               const char *url, const char *method,
                               const char *version, const char *upload_data,
                               size_t *upload_data_size, void **con_cls) {
    (void)cls;
    (void)version;

    if (!*con_cls) {
        struct connection_info_struct *info = calloc(1, sizeof(*info));
        if (!info) return MHD_NO;
        info->body_limit = body_limit_for(connection, url);
        *con_cls = info;
        return MHD_YES;
    }

    struct connection_info_struct *info = *con_cls;
    if (*upload_data_size != 0) {
        int stored = append_body(info, upload_data, *upload_data_size);
        *upload_data_size = 0;
        return stored == 0 ? MHD_YES : MHD_NO;
    }

    return (enum MHD_Result)dispatch(connection, url, method, info);
}

void request_completed(void *cls, struct MHD_Connection *connection,
                       void **con_cls, enum MHD_RequestTerminationCode toe) {
    (void)cls;
    (void)connection;
    (void)toe;

    struct connection_info_struct *info = *con_cls;
    if (!info) return;
    if (info->data) {
        OPENSSL_cleanse(info->data, info->data_len);
        free(info->data);
    }
    free(info);
    *con_cls = NULL;
}
