#include "handlers.h"
#include "db.h"
#include "qr.h"
#include "ratelimit.h"
#include "utils.h"
#include "assets.h"
#include "index_html.h"
#include "password_html.h"
#include "stats_html.h"
#include "inspect_html.h"
#include "error_html.h"
#include "admin_html.h"
#include <arpa/inet.h>
#include <cjson/cJSON.h>
#include <ctype.h>
#include <errno.h>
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

#define MAX_URL_LEN 2048U
#define MAX_URL_BUFFER (MAX_URL_LEN + 1U)
#define MAX_SLUG_LEN 32U
#define MAX_SLUG_LENGTH (MAX_SLUG_LEN - 1U)
#define MAX_PASSWORD_LEN 128U
#define MAX_TITLE_LEN 160U
#define MAX_TAGS_LEN 128U
#define MAX_REQUEST_BODY 8192U
#define MAX_BULK_BODY (64U * 1024U)
#define MAX_RESTORE_BODY (8U * 1024U * 1024U)
#define MAX_TTL_HOURS 8760
#define MAX_CLICKS_LIMIT 1000000
#define MAX_FULL_URL_LEN 512U

#define CREATE_RATE_LIMIT 20
#define UNLOCK_RATE_LIMIT 5
#define UNLOCK_LINK_HOURLY_LIMIT 600
#define STATS_RATE_LIMIT 60
#define ADMIN_RATE_LIMIT 30

#define AUTH_FAILURE_LIMIT 10

static void scoped_key(const char *scope, const char *ip, char *key_out, size_t key_out_len) {
    char client[64];
    rate_limit_client_key(ip, client, sizeof(client));
    snprintf(key_out, key_out_len, "%s:%s", scope, client);
}

static int scoped_rate_limit(const char *scope, const char *ip, int max_per_min) {
    if (!ip || !ip[0]) return -1;
    char key[128];
    scoped_key(scope, ip, key, sizeof(key));
    return check_rate_limit(key, max_per_min);
}

// Set by main() from the API_KEY and BASE_URL environment variables.
const char *g_api_key = NULL;
const char *g_base_url = "https://c.micutu.com";

struct connection_info_struct {
    char *data;
    size_t data_len;
    size_t body_limit;
    int body_too_large;
};

static void add_security_headers(struct MHD_Response *response) {
    MHD_add_response_header(response, "X-Content-Type-Options", "nosniff");
    MHD_add_response_header(response, "X-Frame-Options", "DENY");
    MHD_add_response_header(response, "X-Permitted-Cross-Domain-Policies", "none");
    MHD_add_response_header(response, "Referrer-Policy", "no-referrer");
    MHD_add_response_header(response, "Permissions-Policy", "geolocation=(), microphone=(), camera=()");
    MHD_add_response_header(response, "Cross-Origin-Opener-Policy", "same-origin");
    MHD_add_response_header(response, "Cross-Origin-Resource-Policy", "same-origin");
    MHD_add_response_header(response, "Cache-Control", "no-store, max-age=0");
    MHD_add_response_header(response, "Pragma", "no-cache");
    MHD_add_response_header(response, "Content-Security-Policy",
                            "default-src 'self'; base-uri 'none'; form-action 'self'; "
                            "frame-ancestors 'none'; object-src 'none'; connect-src 'self'; "
                            "img-src 'self' data:; script-src 'self'; style-src 'self'");
}

static int send_json_response(struct MHD_Connection *connection, unsigned int status_code,
                              const char *json_str) {
    if (!json_str) return MHD_NO;

    struct MHD_Response *response = MHD_create_response_from_buffer(
        strlen(json_str), (void *)json_str, MHD_RESPMEM_MUST_COPY);
    if (!response) return MHD_NO;

    MHD_add_response_header(response, "Content-Type", "application/json; charset=utf-8");
    add_security_headers(response);
    int ret = MHD_queue_response(connection, status_code, response);
    MHD_destroy_response(response);
    return ret;
}

static int send_error(struct MHD_Connection *connection, unsigned int status_code,
                      const char *message) {
    cJSON *json = cJSON_CreateObject();
    if (!json || !cJSON_AddStringToObject(json, "error", message)) {
        cJSON_Delete(json);
        return send_json_response(connection, status_code, "{\"error\":\"Request failed\"}");
    }

    char *json_str = cJSON_PrintUnformatted(json);
    cJSON_Delete(json);
    if (!json_str) return send_json_response(connection, status_code, "{\"error\":\"Request failed\"}");

    int ret = send_json_response(connection, status_code, json_str);
    free(json_str);
    return ret;
}

static int send_busy(struct MHD_Connection *connection) {
    return send_error(connection, MHD_HTTP_SERVICE_UNAVAILABLE, "Busy checking passwords. Try again in a moment.");
}

static int send_html(struct MHD_Connection *connection, unsigned int status_code,
                     const char *html) {
    if (!html) return MHD_NO;

    struct MHD_Response *response = MHD_create_response_from_buffer(
        strlen(html), (void *)html, MHD_RESPMEM_PERSISTENT);
    if (!response) return MHD_NO;

    MHD_add_response_header(response, "Content-Type", "text/html; charset=utf-8");
    add_security_headers(response);
    int ret = MHD_queue_response(connection, status_code, response);
    MHD_destroy_response(response);
    return ret;
}

static int send_html_dynamic(struct MHD_Connection *connection, unsigned int status_code,
                             char *html) {
    if (!html) return MHD_NO;

    struct MHD_Response *response = MHD_create_response_from_buffer(
        strlen(html), html, MHD_RESPMEM_MUST_FREE);
    if (!response) {
        free(html);
        return MHD_NO;
    }

    MHD_add_response_header(response, "Content-Type", "text/html; charset=utf-8");
    add_security_headers(response);
    int ret = MHD_queue_response(connection, status_code, response);
    MHD_destroy_response(response);
    return ret;
}

static int send_dynamic_buffer(struct MHD_Connection *connection, unsigned int status_code,
                               char *buffer, const char *content_type,
                               const char *content_disposition) {
    if (!buffer) return MHD_NO;

    struct MHD_Response *response = MHD_create_response_from_buffer(
        strlen(buffer), buffer, MHD_RESPMEM_MUST_FREE);
    if (!response) {
        free(buffer);
        return MHD_NO;
    }

    MHD_add_response_header(response, "Content-Type", content_type);
    if (content_disposition) {
        MHD_add_response_header(response, "Content-Disposition", content_disposition);
    }
    add_security_headers(response);
    int ret = MHD_queue_response(connection, status_code, response);
    MHD_destroy_response(response);
    return ret;
}

static int send_text_response(struct MHD_Connection *connection, unsigned int status_code,
                              const char *text, const char *content_type) {
    struct MHD_Response *response = MHD_create_response_from_buffer(
        strlen(text), (void *)text, MHD_RESPMEM_PERSISTENT);
    if (!response) return MHD_NO;

    MHD_add_response_header(response, "Content-Type", content_type);
    add_security_headers(response);
    int ret = MHD_queue_response(connection, status_code, response);
    MHD_destroy_response(response);
    return ret;
}

static int send_empty_response(struct MHD_Connection *connection, unsigned int status_code) {
    static const char empty[] = "";
    struct MHD_Response *response = MHD_create_response_from_buffer(
        0, (void *)empty, MHD_RESPMEM_PERSISTENT);
    if (!response) return MHD_NO;

    add_security_headers(response);
    int ret = MHD_queue_response(connection, status_code, response);
    MHD_destroy_response(response);
    return ret;
}

static int send_error_page(struct MHD_Connection *connection, unsigned int code,
                           const char *title, const char *desc) {
    char page_title[128];
    int title_len = snprintf(page_title, sizeof(page_title), "%u - %s", code, title);
    if (title_len < 0 || (size_t)title_len >= sizeof(page_title)) {
        return send_error(connection, code, "Request failed");
    }

    int html_len = snprintf(NULL, 0, ERROR_HTML_TEMPLATE, page_title, (int)code, title, desc);
    if (html_len < 0) return send_error(connection, code, "Request failed");

    char *html = malloc((size_t)html_len + 1U);
    if (!html) return send_error(connection, MHD_HTTP_INTERNAL_SERVER_ERROR, "Memory error");
    snprintf(html, (size_t)html_len + 1U, ERROR_HTML_TEMPLATE, page_title, (int)code, title, desc);
    return send_html_dynamic(connection, code, html);
}

static int api_key_is_configured(void) {
    return g_api_key && g_api_key[0] != '\0';
}

static int check_admin_api_key(struct MHD_Connection *connection) {
    if (!api_key_is_configured()) return 0;

    const char *provided = MHD_lookup_connection_value(
        connection, MHD_HEADER_KIND, "X-API-Key");
    if (!provided) return 0;

    size_t expected_len = strlen(g_api_key);
    size_t provided_len = strlen(provided);
    if (expected_len != provided_len) return 0;
    return CRYPTO_memcmp(g_api_key, provided, expected_len) == 0;
}

static const char *request_credential(struct MHD_Connection *connection) {
    const char *key = MHD_lookup_connection_value(connection, MHD_HEADER_KIND, "X-API-Key");
    return key ? key : MHD_lookup_connection_value(connection, MHD_HEADER_KIND, "X-Creator-Token");
}

static int check_create_permission(struct MHD_Connection *connection,
                                   char *actor_out, size_t actor_len) {
    if (check_admin_api_key(connection)) {
        snprintf(actor_out, actor_len, "%s", "admin");
        return 1;
    }
    const char *credential = request_credential(connection);
    return credential && verify_creator_token(credential, actor_out, actor_len);
}

// Every rejected credential goes through here: failures are throttled per client and
// only the first ones in a window are audited, so guessing cannot fill the database.
static int reject_credentials(struct MHD_Connection *connection, const char *client_ip,
                              const char *target) {
    char key[128];
    scoped_key("auth-failed", client_ip, key, sizeof(key));
    if (check_rate_limit(key, AUTH_FAILURE_LIMIT) != 0) {
        return send_error(connection, MHD_HTTP_TOO_MANY_REQUESTS, "Too many failed attempts. Wait a minute.");
    }
    (void)record_audit_event("auth.failed", "anonymous", target, client_ip, "Invalid or missing credentials");
    return send_error(connection, MHD_HTTP_UNAUTHORIZED, "Invalid or missing API key");
}

static int is_reserved_slug(const char *slug) {
    static const char *const reserved[] = {
        "admin", "api", "assets", "badge", "bio", "docs", "favicon.ico", "favicon.svg",
        "health", "inspect", "manifest.json", "metrics", "og", "openapi.json", "p", "qr",
        "robots.txt", "shorten", "sitemap.xml", "stats", "trends", "unlock"
    };

    for (size_t i = 0; i < sizeof(reserved) / sizeof(reserved[0]); i++) {
        if (strcasecmp(slug, reserved[i]) == 0) return 1;
    }
    return 0;
}

static int canonicalize_ip(const char *candidate, char *output, socklen_t output_len) {
    if (!candidate || !output || output_len == 0) return 0;

    struct in_addr ipv4;
    if (inet_pton(AF_INET, candidate, &ipv4) == 1) {
        return inet_ntop(AF_INET, &ipv4, output, output_len) != NULL;
    }

    struct in6_addr ipv6;
    if (inet_pton(AF_INET6, candidate, &ipv6) == 1) {
        return inet_ntop(AF_INET6, &ipv6, output, output_len) != NULL;
    }
    return 0;
}

static void get_client_ip(struct MHD_Connection *connection, char *output, socklen_t output_len) {
    snprintf(output, output_len, "%s", "unknown");
    int peer_is_proxy = 0;
    const union MHD_ConnectionInfo *info = MHD_get_connection_info(
        connection, MHD_CONNECTION_INFO_CLIENT_ADDRESS);
    if (info && info->client_addr && info->client_addr->sa_family == AF_INET) {
        const struct sockaddr_in *address = (const struct sockaddr_in *)info->client_addr;
        peer_is_proxy = (ntohl(address->sin_addr.s_addr) >> 24U) == 127U;
        (void)inet_ntop(AF_INET, &address->sin_addr, output, output_len);
    }

    // X-Real-IP is only meaningful when it was set by the reverse proxy on this host.
    if (peer_is_proxy) {
        const char *forwarded_ip = MHD_lookup_connection_value(connection, MHD_HEADER_KIND, "X-Real-IP");
        char forwarded[INET6_ADDRSTRLEN];
        if (canonicalize_ip(forwarded_ip, forwarded, (socklen_t)sizeof(forwarded))) {
            snprintf(output, output_len, "%s", forwarded);
        }
    }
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

static int is_json_content_type(struct MHD_Connection *connection) {
    const char *content_type = MHD_lookup_connection_value(
        connection, MHD_HEADER_KIND, "Content-Type");
    const char json_type[] = "application/json";
    size_t json_type_len = sizeof(json_type) - 1U;

    if (!content_type || strncasecmp(content_type, json_type, json_type_len) != 0) return 0;
    return content_type[json_type_len] == '\0' || content_type[json_type_len] == ';' ||
           isspace((unsigned char)content_type[json_type_len]);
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

static int get_optional_string(cJSON *json, const char *key, size_t max_len,
                               const char **out_val) {
    cJSON *item = cJSON_GetObjectItemCaseSensitive(json, key);
    *out_val = NULL;
    if (!item || cJSON_IsNull(item)) return 0;
    if (!cJSON_IsString(item) || !item->valuestring) return -1;

    size_t len = strnlen(item->valuestring, max_len + 1U);
    if (len > max_len || !is_valid_text(item->valuestring)) return -1;
    if (len > 0) *out_val = item->valuestring;
    return 0;
}

static int get_optional_int_range(cJSON *json, const char *key,
                                  int min_val, int max_val, int default_val,
                                  int *out_val) {
    cJSON *item = cJSON_GetObjectItemCaseSensitive(json, key);
    *out_val = default_val;
    if (!item || cJSON_IsNull(item)) return 0;
    if (!cJSON_IsNumber(item) || !isfinite(item->valuedouble) ||
        floor(item->valuedouble) != item->valuedouble ||
        item->valuedouble < (double)min_val || item->valuedouble > (double)max_val) {
        return -1;
    }
    *out_val = (int)item->valuedouble;
    return 0;
}

static int send_short_link_created_json(struct MHD_Connection *connection,
                                        unsigned int status_code, const char *slug,
                                        int idempotent_replay) {
    char full_url[MAX_FULL_URL_LEN];
    char qr_url[MAX_FULL_URL_LEN];
    char stats_url[MAX_FULL_URL_LEN];
    char inspect_url[MAX_FULL_URL_LEN];
    int full_url_len = snprintf(full_url, sizeof(full_url), "%s/%s", g_base_url, slug);
    snprintf(qr_url, sizeof(qr_url), "%s/qr/%s.svg", g_base_url, slug);
    snprintf(stats_url, sizeof(stats_url), "%s/stats/%s", g_base_url, slug);
    snprintf(inspect_url, sizeof(inspect_url), "%s/inspect/%s", g_base_url, slug);
    if (full_url_len < 0 || (size_t)full_url_len >= sizeof(full_url)) {
        log_error("Configured base URL is too long");
        return send_error(connection, MHD_HTTP_INTERNAL_SERVER_ERROR, "Service configuration error");
    }

    cJSON *response_json = cJSON_CreateObject();
    if (!response_json ||
        !cJSON_AddStringToObject(response_json, "short_url", full_url) ||
        !cJSON_AddStringToObject(response_json, "slug", slug) ||
        !cJSON_AddStringToObject(response_json, "qr_url", qr_url) ||
        !cJSON_AddStringToObject(response_json, "stats_url", stats_url) ||
        !cJSON_AddStringToObject(response_json, "inspect_url", inspect_url) ||
        !cJSON_AddBoolToObject(response_json, "idempotent_replay", idempotent_replay)) {
        cJSON_Delete(response_json);
        return send_error(connection, MHD_HTTP_INTERNAL_SERVER_ERROR, "Memory error");
    }
    char *response_text = cJSON_PrintUnformatted(response_json);
    cJSON_Delete(response_json);
    if (!response_text) return send_error(connection, MHD_HTTP_INTERNAL_SERVER_ERROR, "Memory error");

    int ret = send_json_response(connection, status_code, response_text);
    free(response_text);
    return ret;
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

struct link_request {
    struct link_options opts;
    char url[MAX_URL_BUFFER];
    char geo_country[4];
};

static int json_flag(const cJSON *json, const char *key, int fallback) {
    const cJSON *item = cJSON_GetObjectItemCaseSensitive(json, key);
    if (cJSON_IsBool(item)) return cJSON_IsTrue(item) ? 1 : 0;
    if (cJSON_IsNumber(item)) return item->valueint != 0;
    return fallback;
}

// Reads an optional destination. Returns NULL when absent or valid, otherwise an error.
static const char *parse_destination(cJSON *json, const char *key, const char **out) {
    if (get_optional_string(json, key, MAX_URL_LEN, out) != 0) return "Destination URLs must be text under 2048 characters";
    if (!*out) return NULL;
    if (!is_safe_redirect_url(*out, g_base_url, MAX_URL_LEN)) return "Every destination must be a public HTTP or HTTPS URL";
    if (is_domain_blacklisted(*out)) return "Destination domain is blocked by security blacklist";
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

// Stores a parsed link under a custom or generated slug. Returns NULL on success;
// otherwise sets the HTTP status and returns the message.
static const char *store_link(cJSON *json, const struct link_request *request,
                              char slug[MAX_SLUG_LEN], unsigned int *status_out) {
    const cJSON *custom = cJSON_GetObjectItemCaseSensitive(json, "custom_slug");
    int is_custom = cJSON_IsString(custom) && custom->valuestring && custom->valuestring[0] != '\0';
    *status_out = MHD_HTTP_BAD_REQUEST;
    if (is_custom) {
        if (strnlen(custom->valuestring, 129U) > 128U) return "Custom slug is too long";
        slugify(custom->valuestring, slug, (int)MAX_SLUG_LEN);
        if (!is_valid_slug(slug, MAX_SLUG_LENGTH) || is_reserved_slug(slug)) return "Custom slug is invalid or reserved";
    }

    int hashes_password = request->opts.password != NULL;
    if (hashes_password && kdf_slot_acquire() != 0) {
        *status_out = MHD_HTTP_SERVICE_UNAVAILABLE;
        return "Busy hashing passwords. Try again in a moment.";
    }
    int result = -1;
    for (int attempt = 0; attempt < (is_custom ? 1 : 5) && result != 0; attempt++) {
        if (!is_custom && generate_random_slug(slug, 8U) != 0) break;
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
    if (!check_create_permission(connection, actor, sizeof(actor))) {
        return reject_credentials(connection, client_ip, "restricted");
    }
    if (scoped_rate_limit("create", client_ip, CREATE_RATE_LIMIT) != 0) {
        return send_error(connection, MHD_HTTP_TOO_MANY_REQUESTS, "Rate limit exceeded");
    }

    // Keys are scoped to the credential: one token can neither probe nor replay the
    // requests of another.
    const char *idemp_header = MHD_lookup_connection_value(
        connection, MHD_HEADER_KIND, "Idempotency-Key");
    char idempotency_key[96] = {0};
    if (idemp_header && idemp_header[0]) {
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
            return send_short_link_created_json(connection, MHD_HTTP_OK, existing_slug, 1);
        }
    }

    struct link_request request;
    const char *error = parse_link_request(json, &request);
    if (error) return send_error(connection, MHD_HTTP_BAD_REQUEST, error);
    request.opts.idempotency_key = idempotency_key;

    char slug[MAX_SLUG_LEN];
    unsigned int status = MHD_HTTP_BAD_REQUEST;
    error = store_link(json, &request, slug, &status);
    if (error) return send_error(connection, status, error);

    (void)record_audit_event("link.create", actor, slug, client_ip, request.url);
    log_message("Created short link: %s (by %s)", slug, actor);
    return send_short_link_created_json(connection, MHD_HTTP_CREATED, slug, 0);
}

static int handle_bulk_shorten(struct MHD_Connection *connection, const char *client_ip,
                               cJSON *json) {
    char actor[96];
    if (!check_create_permission(connection, actor, sizeof(actor))) {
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
        if (!error) error = store_link(entry, &request, slug, &status);

        cJSON *item = cJSON_CreateObject();
        const char *input_url = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(entry, "url"));
        cJSON_AddStringToObject(item, "url", input_url && is_valid_text(input_url) ? input_url : "");
        if (error) {
            cJSON_AddStringToObject(item, "error", error);
        } else {
            char short_url[MAX_FULL_URL_LEN];
            char qr_url[MAX_FULL_URL_LEN];
            snprintf(short_url, sizeof(short_url), "%s/%s", g_base_url, slug);
            snprintf(qr_url, sizeof(qr_url), "%s/qr/%s.svg", g_base_url, slug);
            cJSON_AddStringToObject(item, "slug", slug);
            cJSON_AddStringToObject(item, "short_url", short_url);
            cJSON_AddStringToObject(item, "qr_url", qr_url);
            created++;
        }
        if (!cJSON_AddItemToArray(results, item)) cJSON_Delete(item);
    }

    cJSON_AddNumberToObject(root, "created", created);
    cJSON_AddNumberToObject(root, "failed", count - created);
    char *text = cJSON_PrintUnformatted(root);
    cJSON_Delete(root);
    if (!text) return send_error(connection, MHD_HTTP_INTERNAL_SERVER_ERROR, "Memory error");
    char details[64];
    snprintf(details, sizeof(details), "created=%d failed=%d", created, count - created);
    (void)record_audit_event("link.bulk_create", actor, "batch", client_ip, details);
    int ret = send_json_response(connection, created > 0 ? MHD_HTTP_CREATED : MHD_HTTP_BAD_REQUEST, text);
    free(text);
    return ret;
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
    if (kdf_slot_acquire() != 0) return send_busy(connection);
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

    // Claim the click before revealing the destination so max_clicks cannot be raced
    int visit_result = record_request_visit(connection, slug, client_ip);
    if (visit_result == -3) return send_error(connection, MHD_HTTP_GONE, "Link expired or click limit reached");
    if (visit_result != 0) return send_error(connection, MHD_HTTP_SERVICE_UNAVAILABLE, "Could not open this link right now");

    cJSON *response_json = cJSON_CreateObject();
    if (!response_json || !cJSON_AddStringToObject(response_json, "url", target_url)) {
        cJSON_Delete(response_json);
        return send_error(connection, MHD_HTTP_INTERNAL_SERVER_ERROR, "Memory error");
    }
    char *response_text = cJSON_PrintUnformatted(response_json);
    cJSON_Delete(response_json);
    if (!response_text) return send_error(connection, MHD_HTTP_INTERNAL_SERVER_ERROR, "Memory error");

    int ret = send_json_response(connection, MHD_HTTP_OK, response_text);
    free(response_text);
    return ret;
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
    if (!check_admin_api_key(connection)) {
        return reject_credentials(connection, client_ip, "restricted");
    }
    if (scoped_rate_limit("admin", client_ip, ADMIN_RATE_LIMIT) != 0) {
        return send_error(connection, MHD_HTTP_TOO_MANY_REQUESTS, "Rate limit exceeded");
    }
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

    unsigned int status = MHD_HTTP_OK;
    error = apply_link_update(slug, &update, &status);
    if (error) return send_error(connection, status, error);

    (void)record_audit_event("link.update", "admin", slug, client_ip, update.url);
    return send_json_response(connection, MHD_HTTP_OK, "{\"updated\":true}");
}

static int handle_admin_create_token(struct MHD_Connection *connection, const char *client_ip,
                                     cJSON *json) {
    if (!check_admin_api_key(connection)) {
        return reject_credentials(connection, client_ip, "restricted");
    }
    if (scoped_rate_limit("admin", client_ip, ADMIN_RATE_LIMIT) != 0) {
        return send_error(connection, MHD_HTTP_TOO_MANY_REQUESTS, "Rate limit exceeded");
    }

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
    if (!check_admin_api_key(connection)) {
        return reject_credentials(connection, client_ip, "restricted");
    }
    if (scoped_rate_limit("admin", client_ip, ADMIN_RATE_LIMIT) != 0) {
        return send_error(connection, MHD_HTTP_TOO_MANY_REQUESTS, "Rate limit exceeded");
    }

    int expired = cleanup_expired_links();
    if (expired < 0) expired = 0;

    char buf[64];
    snprintf(buf, sizeof(buf), "{\"expired_removed\":%d}", expired);
    (void)record_audit_event("admin.cleanup", "admin", NULL, client_ip, buf);
    return send_json_response(connection, MHD_HTTP_OK, buf);
}

static int handle_admin_bulk_action(struct MHD_Connection *connection, const char *client_ip,
                                    cJSON *json) {
    if (!check_admin_api_key(connection)) {
        return reject_credentials(connection, client_ip, "restricted");
    }
    if (scoped_rate_limit("admin", client_ip, ADMIN_RATE_LIMIT) != 0) {
        return send_error(connection, MHD_HTTP_TOO_MANY_REQUESTS, "Rate limit exceeded");
    }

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
    if (!check_admin_api_key(connection)) {
        return reject_credentials(connection, client_ip, "restricted");
    }
    if (scoped_rate_limit("admin", client_ip, ADMIN_RATE_LIMIT) != 0) {
        return send_error(connection, MHD_HTTP_TOO_MANY_REQUESTS, "Rate limit exceeded");
    }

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
    if (!check_admin_api_key(connection)) {
        return reject_credentials(connection, client_ip, "restricted");
    }
    if (scoped_rate_limit("admin", client_ip, ADMIN_RATE_LIMIT) != 0) {
        return send_error(connection, MHD_HTTP_TOO_MANY_REQUESTS, "Rate limit exceeded");
    }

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
    if (!check_admin_api_key(connection)) {
        return reject_credentials(connection, client_ip, "restricted");
    }
    if (scoped_rate_limit("admin", client_ip, ADMIN_RATE_LIMIT) != 0) {
        return send_error(connection, MHD_HTTP_TOO_MANY_REQUESTS, "Rate limit exceeded");
    }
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

static int handle_inspect_page(struct MHD_Connection *connection, const char *slug,
                               const char *client_ip) {
    if (!is_valid_slug(slug, MAX_SLUG_LENGTH)) {
        return send_error_page(connection, MHD_HTTP_BAD_REQUEST, "Bad Request", "The link identifier is invalid.");
    }
    if (scoped_rate_limit("read", client_ip, STATS_RATE_LIMIT) != 0) {
        return send_error_page(connection, MHD_HTTP_TOO_MANY_REQUESTS, "Too Many Requests", "Please wait a moment and try again.");
    }

    char *json_str = get_link_inspect_json(slug);
    if (!json_str) {
        return send_error_page(connection, MHD_HTTP_NOT_FOUND, "Not Found", "This short link does not exist.");
    }

    cJSON *info = cJSON_Parse(json_str);
    free(json_str);
    if (!info) return send_error(connection, MHD_HTTP_INTERNAL_SERVER_ERROR, "Memory error");

    const char *status = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(info, "status"));
    const char *title = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(info, "title"));
    const char *target = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(info, "target_url"));
    const char *created = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(info, "created_at"));
    const char *expires = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(info, "expires_at"));
    int has_pwd = cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(info, "has_password"));
    cJSON *visits_item = cJSON_GetObjectItemCaseSensitive(info, "total_visits");
    int visits = visits_item ? visits_item->valueint : 0;

    char esc_status[64], esc_title[1024], esc_target[2200], esc_created[64], esc_expires[64];
    html_escape(status ? status : "active", esc_status, sizeof(esc_status));
    html_escape(title ? title : "-", esc_title, sizeof(esc_title));
    html_escape(has_pwd ? "Protected (Requires Password)" : (target ? target : "Unavailable"),
                esc_target, sizeof(esc_target));
    html_escape(created ? created : "-", esc_created, sizeof(esc_created));
    html_escape(expires ? expires : "Never", esc_expires, sizeof(esc_expires));
    cJSON_Delete(info);

    const char *pwd_label = has_pwd ? "Yes (PBKDF2-SHA256)" : "No";
    int html_len = snprintf(NULL, 0, INSPECT_HTML_TEMPLATE,
                            slug, slug, slug, slug,
                            esc_status, esc_title, esc_target, pwd_label,
                            visits, esc_created, esc_expires,
                            slug, slug, slug);
    if (html_len < 0) return send_error(connection, MHD_HTTP_INTERNAL_SERVER_ERROR, "Rendering error");

    char *html = malloc((size_t)html_len + 1U);
    if (!html) return send_error(connection, MHD_HTTP_INTERNAL_SERVER_ERROR, "Memory error");
    snprintf(html, (size_t)html_len + 1U, INSPECT_HTML_TEMPLATE,
             slug, slug, slug, slug,
             esc_status, esc_title, esc_target, pwd_label,
             visits, esc_created, esc_expires,
             slug, slug, slug);
    return send_html_dynamic(connection, MHD_HTTP_OK, html);
}

static int handle_social_preview_page(struct MHD_Connection *connection, const char *slug,
                                      const char *client_ip) {
    if (!is_valid_slug(slug, MAX_SLUG_LENGTH)) {
        return send_error_page(connection, MHD_HTTP_BAD_REQUEST, "Bad Request", "The link identifier is invalid.");
    }
    if (scoped_rate_limit("read", client_ip, STATS_RATE_LIMIT) != 0) {
        return send_error_page(connection, MHD_HTTP_TOO_MANY_REQUESTS, "Too Many Requests", "Please wait a moment.");
    }

    char *json_str = get_link_inspect_json(slug);
    if (!json_str) {
        return send_error_page(connection, MHD_HTTP_NOT_FOUND, "Not Found", "This short link does not exist.");
    }

    cJSON *info = cJSON_Parse(json_str);
    free(json_str);
    if (!info) return send_error(connection, MHD_HTTP_INTERNAL_SERVER_ERROR, "Memory error");

    const char *title = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(info, "title"));
    const char *domain = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(info, "target_domain"));
    cJSON *visits_item = cJSON_GetObjectItemCaseSensitive(info, "total_visits");
    int visits = visits_item ? visits_item->valueint : 0;

    char esc_title[1024], esc_domain[256];
    html_escape(title && title[0] ? title : slug, esc_title, sizeof(esc_title));
    html_escape(domain && domain[0] ? domain : "protected destination", esc_domain, sizeof(esc_domain));
    cJSON_Delete(info);

    int html_len = snprintf(NULL, 0, SOCIAL_PREVIEW_HTML_TEMPLATE,
                            esc_title, esc_domain, visits, g_base_url, slug, g_base_url, slug,
                            esc_title, esc_domain, esc_title, esc_title, esc_domain,
                            slug, slug, slug, slug, visits);
    if (html_len < 0) return send_error(connection, MHD_HTTP_INTERNAL_SERVER_ERROR, "Rendering error");

    char *html = malloc((size_t)html_len + 1U);
    if (!html) return send_error(connection, MHD_HTTP_INTERNAL_SERVER_ERROR, "Memory error");
    snprintf(html, (size_t)html_len + 1U, SOCIAL_PREVIEW_HTML_TEMPLATE,
             esc_title, esc_domain, visits, g_base_url, slug, g_base_url, slug,
             esc_title, esc_domain, esc_title, esc_title, esc_domain,
             slug, slug, slug, slug, visits);
    return send_html_dynamic(connection, MHD_HTTP_OK, html);
}

static int handle_bio_page(struct MHD_Connection *connection, const char *profile,
                           const char *client_ip) {
    size_t prof_len = strlen(profile);
    if (prof_len > 4U && strcmp(profile + prof_len - 4U, ".vcf") == 0) {
        char clean_prof[32];
        size_t base_len = prof_len - 4U;
        if (base_len >= sizeof(clean_prof)) {
            return send_error(connection, MHD_HTTP_BAD_REQUEST, "Invalid profile handle");
        }
        memcpy(clean_prof, profile, base_len);
        clean_prof[base_len] = '\0';
        if (!is_valid_slug(clean_prof, 24U)) {
            return send_error(connection, MHD_HTTP_BAD_REQUEST, "Invalid profile handle");
        }
        if (scoped_rate_limit("read", client_ip, STATS_RATE_LIMIT) != 0) {
            return send_error(connection, MHD_HTTP_TOO_MANY_REQUESTS, "Rate limit exceeded");
        }
        char *vcf = get_bio_vcard(clean_prof, g_base_url);
        if (!vcf) return send_error(connection, MHD_HTTP_INTERNAL_SERVER_ERROR, "Could not generate vCard");
        char disp[96];
        snprintf(disp, sizeof(disp), "attachment; filename=\"%s.vcf\"", clean_prof);
        return send_dynamic_buffer(connection, MHD_HTTP_OK, vcf, "text/vcard; charset=utf-8", disp);
    }

    if (!is_valid_slug(profile, 24U)) {
        return send_error_page(connection, MHD_HTTP_BAD_REQUEST, "Bad Request", "Invalid profile handle.");
    }
    if (scoped_rate_limit("read", client_ip, STATS_RATE_LIMIT) != 0) {
        return send_error_page(connection, MHD_HTTP_TOO_MANY_REQUESTS, "Too Many Requests", "Please wait a moment.");
    }

    char *json_str = get_bio_collection_json(profile);
    if (!json_str) {
        return send_error_page(connection, MHD_HTTP_INTERNAL_SERVER_ERROR, "Error", "Could not load bio profile.");
    }

    cJSON *root = cJSON_Parse(json_str);
    free(json_str);
    if (!root) return send_error(connection, MHD_HTTP_INTERNAL_SERVER_ERROR, "Memory error");

    size_t cap = 8192U;
    char *html = malloc(cap);
    if (!html) {
        cJSON_Delete(root);
        return send_error(connection, MHD_HTTP_INTERNAL_SERVER_ERROR, "Memory error");
    }

    int head_len = snprintf(html, cap, BIO_HTML_HEADER, profile, profile, profile, profile);
    size_t pos = head_len > 0 ? (size_t)head_len : 0;

    cJSON *links = cJSON_GetObjectItemCaseSensitive(root, "links");
    int count = cJSON_IsArray(links) ? cJSON_GetArraySize(links) : 0;
    if (count == 0) {
        int n = snprintf(html + pos, cap - pos,
                         "<div class=\"panel\"><p class=\"hint\">No public links tagged with <code>%s</code> yet.</p></div>\n",
                         profile);
        if (n > 0) pos += (size_t)n;
    } else {
        cJSON *item = NULL;
        cJSON_ArrayForEach(item, links) {
            const char *slug = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(item, "slug"));
            const char *title = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(item, "title"));
            cJSON *clicks_item = cJSON_GetObjectItemCaseSensitive(item, "clicks");
            int clicks = clicks_item ? clicks_item->valueint : 0;
            if (!slug) continue;

            char esc_title[1024];
            html_escape(title && title[0] ? title : slug, esc_title, sizeof(esc_title));
            if (pos + 512U >= cap) break;
            int n = snprintf(html + pos, cap - pos,
                             "<div class=\"field\"><a class=\"btn primary\" href=\"/%s\" rel=\"noopener noreferrer\">"
                             "%s <span class=\"badge tag\">%d visits</span></a></div>\n",
                             slug, esc_title, clicks);
            if (n > 0) pos += (size_t)n;
        }
    }

    cJSON_Delete(root);
    if (pos + 256U < cap) {
        int n = snprintf(html + pos, cap - pos,
                         "<div class=\"actions\"><a class=\"btn btn-sm\" href=\"/bio/%s.vcf\">Save Contact Card (.vcf)</a>"
                         "<a class=\"btn btn-sm\" href=\"/api/bio/%s\" target=\"_blank\">Bio JSON</a></div>\n",
                         profile, profile);
        if (n > 0) pos += (size_t)n;
    }
    snprintf(html + pos, cap - pos, "%s", BIO_HTML_FOOTER);
    return send_html_dynamic(connection, MHD_HTTP_OK, html);
}

static int handle_og_card_request(struct MHD_Connection *connection, const char *raw_slug,
                                  const char *client_ip) {
    char slug[MAX_SLUG_LEN];
    size_t raw_len = strnlen(raw_slug, MAX_SLUG_LEN + 8U);
    if (raw_len == 0 || raw_len >= MAX_SLUG_LEN + 5U) {
        return send_error(connection, MHD_HTTP_BAD_REQUEST, "Invalid slug");
    }
    if (raw_len > 4U && strcmp(raw_slug + raw_len - 4U, ".svg") == 0) {
        raw_len -= 4U;
    }
    if (raw_len >= sizeof(slug)) {
        return send_error(connection, MHD_HTTP_BAD_REQUEST, "Invalid slug");
    }
    memcpy(slug, raw_slug, raw_len);
    slug[raw_len] = '\0';

    if (!is_valid_slug(slug, MAX_SLUG_LENGTH)) {
        return send_error(connection, MHD_HTTP_BAD_REQUEST, "Invalid slug");
    }
    if (scoped_rate_limit("read", client_ip, STATS_RATE_LIMIT) != 0) {
        return send_error(connection, MHD_HTTP_TOO_MANY_REQUESTS, "Rate limit exceeded");
    }

    char *json_str = get_link_inspect_json(slug);
    if (!json_str) {
        return send_error(connection, MHD_HTTP_NOT_FOUND, "Link not found");
    }

    cJSON *info = cJSON_Parse(json_str);
    free(json_str);
    if (!info) return send_error(connection, MHD_HTTP_INTERNAL_SERVER_ERROR, "Memory error");

    const char *title = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(info, "title"));
    const char *domain = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(info, "target_domain"));
    const char *status = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(info, "status"));
    int has_pwd = cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(info, "has_password"));
    cJSON *visits_item = cJSON_GetObjectItemCaseSensitive(info, "total_visits");
    int visits = visits_item ? visits_item->valueint : 0;

    char full_url[MAX_FULL_URL_LEN];
    snprintf(full_url, sizeof(full_url), "%s/%s", g_base_url, slug);

    const char *display_domain = has_pwd ? "Protected (PBKDF2 Lock)" : ((domain && domain[0]) ? domain : "verified destination");
    const char *display_status = has_pwd ? "LOCKED" : ((status && strcmp(status, "active") == 0) ? "VERIFIED" : "INACTIVE");

    char *svg = qr_generate_og_card_svg(full_url, slug, (title && title[0]) ? title : slug,
                                        display_domain, display_status, visits);
    cJSON_Delete(info);
    if (!svg) {
        return send_error(connection, MHD_HTTP_INTERNAL_SERVER_ERROR, "Could not generate OpenGraph SVG card");
    }
    return send_dynamic_buffer(connection, MHD_HTTP_OK, svg, "image/svg+xml; charset=utf-8", NULL);
}

static int handle_qr_request(struct MHD_Connection *connection, const char *raw_slug,
                             const char *client_ip) {
    char slug[MAX_SLUG_LEN];
    size_t raw_len = strnlen(raw_slug, MAX_SLUG_LEN + 8U);
    if (raw_len == 0 || raw_len >= MAX_SLUG_LEN + 5U) {
        return send_error(connection, MHD_HTTP_BAD_REQUEST, "Invalid slug");
    }

    if (raw_len > 4U && strcmp(raw_slug + raw_len - 4U, ".svg") == 0) {
        raw_len -= 4U;
    }
    if (raw_len >= sizeof(slug)) {
        return send_error(connection, MHD_HTTP_BAD_REQUEST, "Invalid slug");
    }
    memcpy(slug, raw_slug, raw_len);
    slug[raw_len] = '\0';

    if (!is_valid_slug(slug, MAX_SLUG_LENGTH)) {
        return send_error(connection, MHD_HTTP_BAD_REQUEST, "Invalid slug");
    }
    if (scoped_rate_limit("read", client_ip, STATS_RATE_LIMIT) != 0) {
        return send_error(connection, MHD_HTTP_TOO_MANY_REQUESTS, "Rate limit exceeded");
    }

    char ignored_url[MAX_URL_BUFFER];
    int requires_pwd = 0;
    int db_res = get_link(slug, ignored_url, sizeof(ignored_url), &requires_pwd);
    if (db_res == -1) {
        return send_error(connection, MHD_HTTP_NOT_FOUND, "Link not found");
    }

    char full_url[MAX_FULL_URL_LEN];
    int len = snprintf(full_url, sizeof(full_url), "%s/%s", g_base_url, slug);
    if (len < 0 || (size_t)len >= sizeof(full_url)) {
        return send_error(connection, MHD_HTTP_INTERNAL_SERVER_ERROR, "Configuration error");
    }

    const char *theme = MHD_lookup_connection_value(connection, MHD_GET_ARGUMENT_KIND, "theme");
    const char *fg_param = MHD_lookup_connection_value(connection, MHD_GET_ARGUMENT_KIND, "fg");
    const char *bg_param = MHD_lookup_connection_value(connection, MHD_GET_ARGUMENT_KIND, "bg");
    const char *border_param = MHD_lookup_connection_value(connection, MHD_GET_ARGUMENT_KIND, "border");

    const char *fg_hex = "#0f172a";
    const char *bg_hex = "#ffffff";
    int border = 4;

    if (theme) {
        if (strcmp(theme, "dark") == 0) { fg_hex = "#e2e8f0"; bg_hex = "#0f172a"; }
        else if (strcmp(theme, "cyber") == 0) { fg_hex = "#38bdf8"; bg_hex = "#0b1120"; }
        else if (strcmp(theme, "emerald") == 0) { fg_hex = "#064e3b"; bg_hex = "#ecfdf5"; }
        else if (strcmp(theme, "sunset") == 0) { fg_hex = "#7c2d12"; bg_hex = "#fff7ed"; }
    }

    char custom_fg[8], custom_bg[8];
    if (fg_param && strlen(fg_param) == 6U) {
        snprintf(custom_fg, sizeof(custom_fg), "#%s", fg_param);
        fg_hex = custom_fg;
    }
    if (bg_param && strlen(bg_param) == 6U) {
        snprintf(custom_bg, sizeof(custom_bg), "#%s", bg_param);
        bg_hex = custom_bg;
    }
    if (border_param && border_param[0]) {
        int b = atoi(border_param);
        if (b >= 1 && b <= 12) border = b;
    }

    char *svg = qr_generate_svg_themed(full_url, border, fg_hex, bg_hex);
    if (!svg) {
        return send_error(connection, MHD_HTTP_INTERNAL_SERVER_ERROR, "Could not generate QR SVG");
    }
    return send_dynamic_buffer(connection, MHD_HTTP_OK, svg, "image/svg+xml; charset=utf-8", NULL);
}

static int handle_badge_request(struct MHD_Connection *connection, const char *raw_slug,
                                const char *client_ip) {
    char slug[MAX_SLUG_LEN];
    size_t raw_len = strnlen(raw_slug, MAX_SLUG_LEN + 8U);
    if (raw_len == 0 || raw_len >= MAX_SLUG_LEN + 5U) {
        return send_error(connection, MHD_HTTP_BAD_REQUEST, "Invalid slug");
    }
    if (raw_len > 4U && strcmp(raw_slug + raw_len - 4U, ".svg") == 0) {
        raw_len -= 4U;
    }
    if (raw_len >= sizeof(slug)) {
        return send_error(connection, MHD_HTTP_BAD_REQUEST, "Invalid slug");
    }
    memcpy(slug, raw_slug, raw_len);
    slug[raw_len] = '\0';

    if (!is_valid_slug(slug, MAX_SLUG_LENGTH)) {
        return send_error(connection, MHD_HTTP_BAD_REQUEST, "Invalid slug");
    }
    if (scoped_rate_limit("read", client_ip, STATS_RATE_LIMIT) != 0) {
        return send_error(connection, MHD_HTTP_TOO_MANY_REQUESTS, "Rate limit exceeded");
    }

    char ignored_url[MAX_URL_BUFFER];
    int requires_pwd = 0;
    int db_res = get_link(slug, ignored_url, sizeof(ignored_url), &requires_pwd);
    if (db_res == -1) {
        return send_error(connection, MHD_HTTP_NOT_FOUND, "Link not found");
    }

    int total = 0;
    int unique = 0;
    (void)get_stats(slug, &total, &unique);

    const char *label_param = MHD_lookup_connection_value(connection, MHD_GET_ARGUMENT_KIND, "label");
    const char *color_param = MHD_lookup_connection_value(connection, MHD_GET_ARGUMENT_KIND, "color");
    const char *metric_param = MHD_lookup_connection_value(connection, MHD_GET_ARGUMENT_KIND, "metric");

    char esc_label[48];
    html_escape((label_param && label_param[0]) ? label_param : slug, esc_label, sizeof(esc_label));

    const char *accent = "#0284c7";
    if (color_param) {
        if (strcmp(color_param, "emerald") == 0) accent = "#059669";
        else if (strcmp(color_param, "amber") == 0) accent = "#d97706";
        else if (strcmp(color_param, "rose") == 0) accent = "#e11d48";
        else if (strcmp(color_param, "violet") == 0) accent = "#7c3aed";
    }

    char value_buf[48];
    if (metric_param && strcmp(metric_param, "unique") == 0) {
        snprintf(value_buf, sizeof(value_buf), "%d unique", unique);
    } else if (metric_param && strcmp(metric_param, "status") == 0) {
        snprintf(value_buf, sizeof(value_buf), "%s", (db_res == 0) ? "active" : "inactive");
    } else {
        snprintf(value_buf, sizeof(value_buf), "%d visits", total);
    }

    int left_w = (int)(strlen(esc_label) * 7U + 18U);
    if (left_w < 54) left_w = 54;
    if (left_w > 180) left_w = 180;
    int right_w = (int)(strlen(value_buf) * 7U + 18U);
    if (right_w < 64) right_w = 64;
    int total_w = left_w + right_w;

    char *svg = malloc(1536U);
    if (!svg) return send_error(connection, MHD_HTTP_INTERNAL_SERVER_ERROR, "Memory error");
    snprintf(svg, 1536U,
             "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"%d\" height=\"20\" role=\"img\" aria-label=\"%s: %s\">"
             "<linearGradient id=\"s\" x2=\"0\" y2=\"100%%\">"
             "<stop offset=\"0\" stop-color=\"#fff\" stop-opacity=\".12\"/>"
             "<stop offset=\"1\" stop-opacity=\".12\"/>"
             "</linearGradient>"
             "<clipPath id=\"r\"><rect width=\"%d\" height=\"20\" rx=\"4\" fill=\"#fff\"/></clipPath>"
             "<g clip-path=\"url(#r)\">"
             "<rect width=\"%d\" height=\"20\" fill=\"#0f172a\"/>"
             "<rect x=\"%d\" width=\"%d\" height=\"20\" fill=\"%s\"/>"
             "<rect width=\"%d\" height=\"20\" fill=\"url(#s)\"/>"
             "</g>"
             "<g fill=\"#fff\" text-anchor=\"middle\" font-family=\"ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace\" text-rendering=\"geometricPrecision\" font-size=\"11\">"
             "<text x=\"%d\" y=\"14\">%s</text>"
             "<text x=\"%d\" y=\"14\" font-weight=\"bold\">%s</text>"
             "</g>"
             "</svg>",
             total_w, esc_label, value_buf,
             total_w, left_w, left_w, right_w, accent, total_w,
             left_w / 2, esc_label, left_w + (right_w / 2), value_buf);
    return send_dynamic_buffer(connection, MHD_HTTP_OK, svg, "image/svg+xml; charset=utf-8", NULL);
}

static int handle_get(struct MHD_Connection *connection, const char *url, const char *client_ip,
                      int is_head) {
    if (strcmp(url, "/health") == 0) {
        return send_json_response(connection, MHD_HTTP_OK, "{\"status\":\"ok\"}");
    }

    // Static C-embedded assets (enables strict CSP with zero 'unsafe-inline')
    if (strcmp(url, "/assets/styles.css") == 0) {
        return send_text_response(connection, MHD_HTTP_OK, APP_CSS, "text/css; charset=utf-8");
    }
    if (strcmp(url, "/assets/index.js") == 0) {
        return send_text_response(connection, MHD_HTTP_OK, INDEX_JS, "application/javascript; charset=utf-8");
    }
    if (strcmp(url, "/assets/admin.js") == 0) {
        return send_text_response(connection, MHD_HTTP_OK, ADMIN_JS, "application/javascript; charset=utf-8");
    }
    if (strcmp(url, "/assets/password.js") == 0) {
        return send_text_response(connection, MHD_HTTP_OK, PASSWORD_JS, "application/javascript; charset=utf-8");
    }
    if (strcmp(url, "/assets/stats.js") == 0) {
        return send_text_response(connection, MHD_HTTP_OK, STATS_JS, "application/javascript; charset=utf-8");
    }
    if (strcmp(url, "/assets/docs.js") == 0) {
        return send_text_response(connection, MHD_HTTP_OK, DOCS_JS, "application/javascript; charset=utf-8");
    }
    if (strcmp(url, "/favicon.svg") == 0) {
        return send_text_response(connection, MHD_HTTP_OK, FAVICON_SVG, "image/svg+xml; charset=utf-8");
    }
    if (strcmp(url, "/favicon.ico") == 0) {
        return send_empty_response(connection, MHD_HTTP_NO_CONTENT);
    }
    if (strcmp(url, "/manifest.json") == 0) {
        return send_text_response(connection, MHD_HTTP_OK, MANIFEST_JSON, "application/manifest+json; charset=utf-8");
    }
    if (strcmp(url, "/docs") == 0) {
        return send_html(connection, MHD_HTTP_OK, DOCS_HTML);
    }

    if (strcmp(url, "/openapi.json") == 0) {
        char *spec = malloc(2560U);
        if (!spec) return send_error(connection, MHD_HTTP_INTERNAL_SERVER_ERROR, "Memory error");
        snprintf(spec, 2560U,
                 "{\n"
                 "  \"openapi\": \"3.0.3\",\n"
                 "  \"info\": {\n"
                 "    \"title\": \"c.micutu.com C17 URL Shortener API\",\n"
                 "    \"version\": \"2.1.0\",\n"
                 "    \"description\": \"High-performance URL shortener, native SVG QR & badge generator, Geo/A-B router, and privacy-first analytics engine in pure C17.\"\n"
                 "  },\n"
                 "  \"servers\": [{ \"url\": \"%s\" }],\n"
                 "  \"paths\": {\n"
                 "    \"/shorten\": { \"post\": { \"summary\": \"Create a short link (supports UTM, A/B, Mobile & Geo routing)\" } },\n"
                 "    \"/api/bulk/shorten\": { \"post\": { \"summary\": \"Batch shorten up to 25 links\" } },\n"
                 "    \"/qr/{slug}.svg\": { \"get\": { \"summary\": \"Generate themed ISO 18004 SVG QR code in pure C\" } },\n"
                 "    \"/og/{slug}.svg\": { \"get\": { \"summary\": \"Generate 1200x630 Widescreen OpenGraph Social Banner SVG with embedded QR\" } },\n"
                 "    \"/badge/{slug}.svg\": { \"get\": { \"summary\": \"Generate dynamic shields-style SVG analytics badge\" } },\n"
                 "    \"/api/inspect/{slug}\": { \"get\": { \"summary\": \"Inspect link safety, routing policies, and metadata\" } },\n"
                 "    \"/api/stats/{slug}\": { \"get\": { \"summary\": \"Query privacy-preserving link analytics, 24h heatmap, and countries\" } },\n"
                 "    \"/api/stats/{slug}/export.csv\": { \"get\": { \"summary\": \"Export per-link analytics (daily, country, device) as CSV\" } },\n"
                 "    \"/api/bio/{tag}\": { \"get\": { \"summary\": \"Query Link-in-Bio public collection\" } },\n"
                 "    \"/bio/{tag}.vcf\": { \"get\": { \"summary\": \"Download RFC 2426 vCard 3.0 contact card for Link-in-Bio hub\" } },\n"
                 "    \"/api/trends\": { \"get\": { \"summary\": \"Query privacy-preserving platform pulse and featured public bio hubs\" } },\n"
                 "    \"/api/admin/links\": { \"get\": { \"summary\": \"Query and filter links\" } },\n"
                 "    \"/api/admin/blacklist\": { \"get\": { \"summary\": \"List blocked domain patterns\" }, \"post\": { \"summary\": \"Add domain pattern to blacklist\" } },\n"
                 "    \"/api/admin/bulk-action\": { \"post\": { \"summary\": \"Batch enable, disable, reset clicks, or delete links\" } },\n"
                 "    \"/api/admin/backup.json\": { \"get\": { \"summary\": \"Export JSON snapshot backup\" } },\n"
                 "    \"/api/admin/restore\": { \"post\": { \"summary\": \"Restore links from JSON snapshot\" } },\n"
                 "    \"/api/admin/maintenance\": { \"post\": { \"summary\": \"Optimize SQLite indexes, purge expired records, and truncate WAL\" } },\n"
                 "    \"/metrics\": { \"get\": { \"summary\": \"Prometheus metrics exporter\" } },\n"
                 "    \"/health\": { \"get\": { \"summary\": \"Service health check\" } }\n"
                 "  }\n"
                 "}\n",
                 g_base_url);
        return send_dynamic_buffer(connection, MHD_HTTP_OK, spec, "application/json; charset=utf-8", NULL);
    }

    if (strcmp(url, "/robots.txt") == 0) {
        char *robots = malloc(512U);
        if (!robots) return send_error(connection, MHD_HTTP_INTERNAL_SERVER_ERROR, "Memory error");
        snprintf(robots, 512U,
                 "User-agent: *\n"
                 "Allow: /\n"
                 "Disallow: /stats/\n"
                 "Disallow: /inspect/\n"
                 "Disallow: /qr/\n"
                 "Disallow: /admin\n"
                 "Disallow: /api/\n"
                 "Sitemap: %s/sitemap.xml\n",
                 g_base_url);
        return send_dynamic_buffer(connection, MHD_HTTP_OK, robots, "text/plain; charset=utf-8", NULL);
    }

    if (strcmp(url, "/sitemap.xml") == 0) {
        char *sitemap = malloc(1024U);
        if (!sitemap) return send_error(connection, MHD_HTTP_INTERNAL_SERVER_ERROR, "Memory error");
        snprintf(sitemap, 1024U,
                 "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
                 "<urlset xmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9\">\n"
                 "  <url>\n"
                 "    <loc>%s/</loc>\n"
                 "    <changefreq>weekly</changefreq>\n"
                 "    <priority>1.0</priority>\n"
                 "  </url>\n"
                 "</urlset>\n",
                 g_base_url);
        return send_dynamic_buffer(connection, MHD_HTTP_OK, sitemap, "application/xml; charset=utf-8", NULL);
    }

    // The page itself has no privileged data. The API key is entered in-memory by the user.
    if (strcmp(url, "/admin") == 0) {
        if (MHD_lookup_connection_value(connection, MHD_GET_ARGUMENT_KIND, "key")) {
            return send_error_page(connection, MHD_HTTP_BAD_REQUEST, "Bad Request",
                                   "API keys must not be sent in URLs. Open /admin and enter it in the form.");
        }
        return send_html(connection, MHD_HTTP_OK, ADMIN_HTML);
    }

    if (strcmp(url, "/api/admin/links") == 0) {
        if (!check_admin_api_key(connection)) {
            return reject_credentials(connection, client_ip, "restricted");
        }
        if (scoped_rate_limit("admin", client_ip, ADMIN_RATE_LIMIT) != 0) {
            return send_error(connection, MHD_HTTP_TOO_MANY_REQUESTS, "Rate limit exceeded");
        }

        const char *q = MHD_lookup_connection_value(connection, MHD_GET_ARGUMENT_KIND, "q");
        const char *tag = MHD_lookup_connection_value(connection, MHD_GET_ARGUMENT_KIND, "tag");
        const char *status = MHD_lookup_connection_value(connection, MHD_GET_ARGUMENT_KIND, "status");
        char *json = query_admin_links_json(q, tag, status, 1000, 0);
        if (!json) return send_error(connection, MHD_HTTP_INTERNAL_SERVER_ERROR, "Database error");
        int ret = send_json_response(connection, MHD_HTTP_OK, json);
        free(json);
        return ret;
    }

    if (strcmp(url, "/api/admin/export.csv") == 0) {
        if (!check_admin_api_key(connection)) {
            return reject_credentials(connection, client_ip, "restricted");
        }
        if (scoped_rate_limit("admin", client_ip, ADMIN_RATE_LIMIT) != 0) {
            return send_error(connection, MHD_HTTP_TOO_MANY_REQUESTS, "Rate limit exceeded");
        }
        char *csv = export_links_csv();
        if (!csv) return send_error(connection, MHD_HTTP_INTERNAL_SERVER_ERROR, "Database error");
        (void)record_audit_event("admin.export_csv", "admin", NULL, client_ip, "Exported links CSV");
        return send_dynamic_buffer(connection, MHD_HTTP_OK, csv, "text/csv; charset=utf-8",
                                   "attachment; filename=\"shortener-links.csv\"");
    }

    if (strcmp(url, "/api/admin/backup.json") == 0) {
        if (!check_admin_api_key(connection)) {
            return reject_credentials(connection, client_ip, "restricted");
        }
        if (scoped_rate_limit("admin", client_ip, ADMIN_RATE_LIMIT) != 0) {
            return send_error(connection, MHD_HTTP_TOO_MANY_REQUESTS, "Rate limit exceeded");
        }
        char *backup = export_links_backup_json();
        if (!backup) return send_error(connection, MHD_HTTP_INTERNAL_SERVER_ERROR, "Database error");
        (void)record_audit_event("admin.backup_json", "admin", NULL, client_ip, "Exported JSON snapshot backup");
        return send_dynamic_buffer(connection, MHD_HTTP_OK, backup, "application/json; charset=utf-8",
                                   "attachment; filename=\"shortener-backup.json\"");
    }

    if (strcmp(url, "/api/admin/tokens") == 0) {
        if (!check_admin_api_key(connection)) {
            return reject_credentials(connection, client_ip, "restricted");
        }
        if (scoped_rate_limit("admin", client_ip, ADMIN_RATE_LIMIT) != 0) {
            return send_error(connection, MHD_HTTP_TOO_MANY_REQUESTS, "Rate limit exceeded");
        }
        char *json = list_api_tokens_json();
        if (!json) return send_error(connection, MHD_HTTP_INTERNAL_SERVER_ERROR, "Database error");
        int ret = send_json_response(connection, MHD_HTTP_OK, json);
        free(json);
        return ret;
    }

    if (strcmp(url, "/api/admin/audit") == 0) {
        if (!check_admin_api_key(connection)) {
            return reject_credentials(connection, client_ip, "restricted");
        }
        if (scoped_rate_limit("admin", client_ip, ADMIN_RATE_LIMIT) != 0) {
            return send_error(connection, MHD_HTTP_TOO_MANY_REQUESTS, "Rate limit exceeded");
        }
        char *json = get_audit_logs_json(100);
        if (!json) return send_error(connection, MHD_HTTP_INTERNAL_SERVER_ERROR, "Database error");
        int ret = send_json_response(connection, MHD_HTTP_OK, json);
        free(json);
        return ret;
    }

    if (strcmp(url, "/api/admin/system") == 0) {
        if (!check_admin_api_key(connection)) {
            return reject_credentials(connection, client_ip, "restricted");
        }
        if (scoped_rate_limit("admin", client_ip, ADMIN_RATE_LIMIT) != 0) {
            return send_error(connection, MHD_HTTP_TOO_MANY_REQUESTS, "Rate limit exceeded");
        }
        char *json = get_system_diagnostics_json(get_uptime_seconds());
        if (!json) return send_error(connection, MHD_HTTP_INTERNAL_SERVER_ERROR, "Database error");
        int ret = send_json_response(connection, MHD_HTTP_OK, json);
        free(json);
        return ret;
    }

    if (strcmp(url, "/api/admin/blacklist") == 0) {
        if (!check_admin_api_key(connection)) {
            return reject_credentials(connection, client_ip, "restricted");
        }
        if (scoped_rate_limit("admin", client_ip, ADMIN_RATE_LIMIT) != 0) {
            return send_error(connection, MHD_HTTP_TOO_MANY_REQUESTS, "Rate limit exceeded");
        }
        char *json = get_domain_blacklist_json();
        if (!json) return send_error(connection, MHD_HTTP_INTERNAL_SERVER_ERROR, "Memory error");
        int ret = send_json_response(connection, MHD_HTTP_OK, json);
        free(json);
        return ret;
    }

    if (strcmp(url, "/metrics") == 0) {
        if (!check_admin_api_key(connection)) {
            return reject_credentials(connection, client_ip, "restricted");
        }
        if (scoped_rate_limit("admin", client_ip, ADMIN_RATE_LIMIT) != 0) {
            return send_error(connection, MHD_HTTP_TOO_MANY_REQUESTS, "Rate limit exceeded");
        }
        char *prom = get_prometheus_metrics(get_uptime_seconds());
        if (!prom) return send_error(connection, MHD_HTTP_INTERNAL_SERVER_ERROR, "Metrics error");
        return send_dynamic_buffer(connection, MHD_HTTP_OK, prom,
                                   "text/plain; version=0.0.4; charset=utf-8", NULL);
    }

    if (strncmp(url, "/api/bio/", 9) == 0) {
        const char *profile = url + 9;
        if (!is_valid_slug(profile, 24U)) {
            return send_error(connection, MHD_HTTP_BAD_REQUEST, "Invalid profile handle");
        }
        if (scoped_rate_limit("read", client_ip, STATS_RATE_LIMIT) != 0) {
            return send_error(connection, MHD_HTTP_TOO_MANY_REQUESTS, "Rate limit exceeded");
        }
        char *json = get_bio_collection_json(profile);
        if (!json) return send_error(connection, MHD_HTTP_INTERNAL_SERVER_ERROR, "Database error");
        int ret = send_json_response(connection, MHD_HTTP_OK, json);
        free(json);
        return ret;
    }

    if (strcmp(url, "/api/trends") == 0) {
        if (scoped_rate_limit("read", client_ip, STATS_RATE_LIMIT) != 0) {
            return send_error(connection, MHD_HTTP_TOO_MANY_REQUESTS, "Rate limit exceeded");
        }
        char *json = get_public_trends_json();
        if (!json) return send_error(connection, MHD_HTTP_INTERNAL_SERVER_ERROR, "Database error");
        int ret = send_json_response(connection, MHD_HTTP_OK, json);
        free(json);
        return ret;
    }

    if (strncmp(url, "/bio/", 5) == 0) {
        return handle_bio_page(connection, url + 5, client_ip);
    }

    if (strncmp(url, "/p/", 3) == 0) {
        return handle_social_preview_page(connection, url + 3, client_ip);
    }

    if (strncmp(url, "/api/stats/", 11) == 0) {
        const char *slug = url + 11;
        size_t s_len = strlen(slug);
        if (s_len > 11U && strcmp(slug + s_len - 11U, "/export.csv") == 0) {
            char clean_slug[MAX_SLUG_LEN];
            size_t base_len = s_len - 11U;
            if (base_len >= sizeof(clean_slug)) {
                return send_error(connection, MHD_HTTP_BAD_REQUEST, "Invalid slug");
            }
            memcpy(clean_slug, slug, base_len);
            clean_slug[base_len] = '\0';
            if (!is_valid_slug(clean_slug, MAX_SLUG_LENGTH)) {
                return send_error(connection, MHD_HTTP_BAD_REQUEST, "Invalid slug");
            }
            if (scoped_rate_limit("read", client_ip, STATS_RATE_LIMIT) != 0) {
                return send_error(connection, MHD_HTTP_TOO_MANY_REQUESTS, "Rate limit exceeded");
            }
            char *csv = export_slug_analytics_csv(clean_slug);
            if (!csv) return send_error(connection, MHD_HTTP_NOT_FOUND, "Link not found");
            char disp[96];
            snprintf(disp, sizeof(disp), "attachment; filename=\"analytics-%s.csv\"", clean_slug);
            return send_dynamic_buffer(connection, MHD_HTTP_OK, csv, "text/csv; charset=utf-8", disp);
        }
        if (!is_valid_slug(slug, MAX_SLUG_LENGTH)) {
            return send_error(connection, MHD_HTTP_BAD_REQUEST, "Invalid slug");
        }
        if (scoped_rate_limit("read", client_ip, STATS_RATE_LIMIT) != 0) {
            return send_error(connection, MHD_HTTP_TOO_MANY_REQUESTS, "Rate limit exceeded");
        }
        char *json = get_detailed_stats_json(slug);
        if (!json) return send_error(connection, MHD_HTTP_NOT_FOUND, "Link not found");
        int ret = send_json_response(connection, MHD_HTTP_OK, json);
        free(json);
        return ret;
    }

    if (strncmp(url, "/api/inspect/", 13) == 0) {
        const char *slug = url + 13;
        if (!is_valid_slug(slug, MAX_SLUG_LENGTH)) {
            return send_error(connection, MHD_HTTP_BAD_REQUEST, "Invalid slug");
        }
        if (scoped_rate_limit("read", client_ip, STATS_RATE_LIMIT) != 0) {
            return send_error(connection, MHD_HTTP_TOO_MANY_REQUESTS, "Rate limit exceeded");
        }
        char *json = get_link_inspect_json(slug);
        if (!json) return send_error(connection, MHD_HTTP_NOT_FOUND, "Link not found");
        int ret = send_json_response(connection, MHD_HTTP_OK, json);
        free(json);
        return ret;
    }

    if (strncmp(url, "/qr/", 4) == 0) {
        return handle_qr_request(connection, url + 4, client_ip);
    }

    if (strncmp(url, "/og/", 4) == 0) {
        return handle_og_card_request(connection, url + 4, client_ip);
    }

    if (strncmp(url, "/badge/", 7) == 0) {
        return handle_badge_request(connection, url + 7, client_ip);
    }

    if (strncmp(url, "/inspect/", 9) == 0) {
        return handle_inspect_page(connection, url + 9, client_ip);
    }

    if (strncmp(url, "/stats/", 7) == 0) {
        const char *slug = url + 7;
        if (!is_valid_slug(slug, MAX_SLUG_LENGTH)) {
            return send_error_page(connection, MHD_HTTP_BAD_REQUEST, "Bad Request", "The link identifier is invalid.");
        }
        if (scoped_rate_limit("read", client_ip, STATS_RATE_LIMIT) != 0) {
            return send_error_page(connection, MHD_HTTP_TOO_MANY_REQUESTS, "Too Many Requests", "Please wait a moment and try again.");
        }

        int requires_password = 0;
        char ignored_url[MAX_URL_BUFFER];
        int db_result = get_link(slug, ignored_url, sizeof(ignored_url), &requires_password);
        if (db_result == -1) return send_error_page(connection, MHD_HTTP_NOT_FOUND, "Not Found", "This short link does not exist.");
        if (db_result == -2 || db_result == -3) return send_error_page(connection, MHD_HTTP_GONE, "Link Expired", "This short link has expired or reached its click limit.");

        int total = 0;
        int unique = 0;
        if (get_stats(slug, &total, &unique) != 0) {
            return send_error(connection, MHD_HTTP_INTERNAL_SERVER_ERROR, "Database error");
        }

        int html_len = snprintf(NULL, 0, STATS_HTML, slug, slug, slug, slug, slug, total, unique, slug);
        if (html_len < 0) return send_error(connection, MHD_HTTP_INTERNAL_SERVER_ERROR, "Rendering error");
        char *html = malloc((size_t)html_len + 1U);
        if (!html) return send_error(connection, MHD_HTTP_INTERNAL_SERVER_ERROR, "Memory error");
        snprintf(html, (size_t)html_len + 1U, STATS_HTML, slug, slug, slug, slug, slug, total, unique, slug);
        return send_html_dynamic(connection, MHD_HTTP_OK, html);
    }

    if (strcmp(url, "/") == 0) {
        return send_html(connection, MHD_HTTP_OK, INDEX_HTML);
    }

    const char *slug = url + 1;
    size_t slug_raw_len = strnlen(slug, MAX_SLUG_LEN + 2U);
    if (slug_raw_len > 1U && slug_raw_len <= MAX_SLUG_LEN && slug[slug_raw_len - 1U] == '+') {
        char clean_slug[MAX_SLUG_LEN];
        memcpy(clean_slug, slug, slug_raw_len - 1U);
        clean_slug[slug_raw_len - 1U] = '\0';
        return handle_inspect_page(connection, clean_slug, client_ip);
    }

    if (!is_valid_slug(slug, MAX_SLUG_LENGTH)) {
        return send_error_page(connection, MHD_HTTP_NOT_FOUND, "Not Found", "This short link does not exist.");
    }

    char target_url[MAX_URL_BUFFER];
    int requires_password = 0;
    int redirect_code = MHD_HTTP_FOUND;
    const char *ua_header = MHD_lookup_connection_value(connection, MHD_HEADER_KIND, "User-Agent");
    const char *cf_country = MHD_lookup_connection_value(connection, MHD_HEADER_KIND, "CF-IPCountry");
    if (!cf_country || !cf_country[0]) {
        cf_country = MHD_lookup_connection_value(connection, MHD_HEADER_KIND, "X-Country-Code");
    }
    char visitor_device[16];
    classify_user_agent(ua_header, visitor_device, sizeof(visitor_device));
    int db_result = get_link_for_visitor(slug, visitor_device, cf_country,
                                         target_url, sizeof(target_url),
                                         &requires_password, &redirect_code);
    if (db_result == -2 || db_result == -3) {
        return send_error_page(connection, MHD_HTTP_GONE, "Link Expired",
                               "This short link has expired or reached its maximum click limit.");
    }
    if (db_result == -5) {
        return send_error_page(connection, MHD_HTTP_FORBIDDEN, "Not Active Yet",
                               "This scheduled short link is not active yet.");
    }
    if (db_result == -6) {
        return send_error_page(connection, MHD_HTTP_GONE, "Link Disabled",
                               "This short link has been disabled by the administrator.");
    }
    if (db_result != 0) {
        return send_error_page(connection, MHD_HTTP_NOT_FOUND, "Not Found", "This short link does not exist.");
    }

    if (requires_password) return send_html(connection, MHD_HTTP_OK, PASSWORD_HTML);
    if (!is_safe_redirect_url(target_url, g_base_url, MAX_URL_LEN)) {
        log_error("Refused redirect for unsafe stored URL on slug %s", slug);
        return send_error_page(connection, MHD_HTTP_INTERNAL_SERVER_ERROR, "Unavailable", "This link cannot be redirected safely.");
    }

    if (is_domain_blacklisted(target_url)) {
        return send_error_page(connection, MHD_HTTP_FORBIDDEN, "Destination Blocked",
                               "This link points to a destination domain that has been flagged as unsafe or blocked by security policy.");
    }

    if (is_social_crawler(ua_header)) {
        return handle_social_preview_page(connection, slug, client_ip);
    }

    // Interstitial safety preview: show destination first, count the visit only on confirmed continue
    const char *direct_param = MHD_lookup_connection_value(connection, MHD_GET_ARGUMENT_KIND, "direct");
    if ((!direct_param || strcmp(direct_param, "1") != 0) && is_interstitial_link(slug)) {
        return handle_inspect_page(connection, slug, client_ip);
    }

    if (is_forward_query_link(slug)) {
        struct query_builder qb;
        qb.buf[0] = '\0';
        qb.len = 0;
        (void)MHD_get_connection_values(connection, MHD_GET_ARGUMENT_KIND, collect_incoming_query_cb, &qb);
        if (qb.len > 0) {
            char merged_url[MAX_URL_BUFFER];
            if (merge_query_string_into_url(target_url, qb.buf, merged_url, sizeof(merged_url)) == 0 &&
                is_safe_redirect_url(merged_url, g_base_url, MAX_URL_LEN)) {
                snprintf(target_url, sizeof(target_url), "%s", merged_url);
            }
        }
    }

    // HEAD requests and browser prefetches are not visits. They must not use up a
    // click, and a limited link does not reveal its destination to them either.
    if (is_head || is_speculative_request(connection)) {
        if (is_click_limited_link(slug)) return send_empty_response(connection, is_head ? MHD_HTTP_OK : MHD_HTTP_SERVICE_UNAVAILABLE);
    } else {
        int visit_result = record_request_visit(connection, slug, client_ip);
        if (visit_result == -3) {
            return send_error_page(connection, MHD_HTTP_GONE, "Link Expired",
                                   "This short link has expired or reached its maximum click limit.");
        }
        if (visit_result != 0) {
            return send_error_page(connection, MHD_HTTP_SERVICE_UNAVAILABLE, "Try Again",
                                   "This link could not be opened right now.");
        }
        log_message("Redirected short link: %s", slug);
    }

    static const char empty[] = "";
    struct MHD_Response *response = MHD_create_response_from_buffer(
        0, (void *)empty, MHD_RESPMEM_PERSISTENT);
    if (!response) return MHD_NO;
    MHD_add_response_header(response, "Location", target_url);
    add_security_headers(response);
    int ret = MHD_queue_response(connection, (unsigned int)redirect_code, response);
    MHD_destroy_response(response);
    return ret;
}

static int handle_delete(struct MHD_Connection *connection, const char *url,
                         const char *client_ip) {
    if (!check_admin_api_key(connection)) {
        return reject_credentials(connection, client_ip, "restricted");
    }
    if (scoped_rate_limit("admin", client_ip, ADMIN_RATE_LIMIT) != 0) {
        return send_error(connection, MHD_HTTP_TOO_MANY_REQUESTS, "Rate limit exceeded");
    }

    if (strncmp(url, "/api/admin/tokens/", 18) == 0) {
        const char *id_str = url + 18;
        char *end = NULL;
        errno = 0;
        long token_id = strtol(id_str, &end, 10);
        if (errno != 0 || end == id_str || *end != '\0' || token_id < 1 || token_id > 1000000) {
            return send_error(connection, MHD_HTTP_BAD_REQUEST, "Invalid token ID");
        }
        if (revoke_api_token((int)token_id) != 0) {
            return send_error(connection, MHD_HTTP_NOT_FOUND, "Token not found");
        }
        (void)record_audit_event("token.revoke", "admin", id_str, client_ip, "Revoked scoped creator token");
        return send_json_response(connection, MHD_HTTP_OK, "{\"revoked\":true}");
    }

    if (strncmp(url, "/api/admin/blacklist/", 21) == 0) {
        const char *pattern = url + 21;
        if (!pattern[0]) return send_error(connection, MHD_HTTP_BAD_REQUEST, "Missing pattern");
        int aff = remove_domain_blacklist(pattern);
        if (aff < 0) return send_error(connection, MHD_HTTP_BAD_REQUEST, "Invalid pattern");
        (void)record_audit_event("blacklist.removed", "admin", pattern, client_ip, "Pattern unblocked");
        return send_json_response(connection, MHD_HTTP_OK, "{\"status\":\"removed\"}");
    }

    const char *slug = url + 1;
    if (!is_valid_slug(slug, MAX_SLUG_LENGTH) || is_reserved_slug(slug)) {
        return send_error(connection, MHD_HTTP_BAD_REQUEST, "Invalid slug");
    }

    if (delete_link(slug) != 0) return send_error(connection, MHD_HTTP_NOT_FOUND, "Slug not found");

    (void)record_audit_event("link.delete", "admin", slug, client_ip, "Deleted link");
    log_message("Deleted short link: %s", slug);
    return send_json_response(connection, MHD_HTTP_OK, "{\"deleted\":true}");
}

// Large bodies are accepted only on the routes that need them, and a snapshot upload
// only after the admin key in the headers has been verified.
static size_t body_limit_for(struct MHD_Connection *connection, const char *url) {
    if (strcmp(url, "/api/admin/restore") == 0 && check_admin_api_key(connection)) return MAX_RESTORE_BODY;
    if (strcmp(url, "/api/bulk/shorten") == 0) return MAX_BULK_BODY;
    return MAX_REQUEST_BODY;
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
    char client_ip[INET6_ADDRSTRLEN];
    get_client_ip(connection, client_ip, (socklen_t)sizeof(client_ip));

    if (strcasecmp(method, "POST") == 0 || strcasecmp(method, "PUT") == 0) {
        if (*upload_data_size != 0) {
            if (info->body_too_large || *upload_data_size > info->body_limit - info->data_len) {
                info->body_too_large = 1;
                *upload_data_size = 0;
                return MHD_YES;
            }

            char *new_data = realloc(info->data, info->data_len + *upload_data_size + 1U);
            if (!new_data) return MHD_NO;
            info->data = new_data;
            memcpy(info->data + info->data_len, upload_data, *upload_data_size);
            info->data_len += *upload_data_size;
            info->data[info->data_len] = '\0';
            *upload_data_size = 0;
            return MHD_YES;
        }

        if (info->body_too_large) {
            return send_error(connection, MHD_HTTP_CONTENT_TOO_LARGE, "Payload too large");
        }
        if (!is_json_content_type(connection)) {
            return send_error(connection, MHD_HTTP_UNSUPPORTED_MEDIA_TYPE, "Content-Type must be application/json");
        }

        cJSON *json = parse_json_body(info);
        if (!json) return send_error(connection, MHD_HTTP_BAD_REQUEST, "Invalid JSON object");

        int ret;
        if (strcasecmp(method, "POST") == 0 && strcmp(url, "/shorten") == 0) {
            ret = handle_shorten(connection, client_ip, json);
        } else if (strcasecmp(method, "POST") == 0 && strcmp(url, "/api/bulk/shorten") == 0) {
            ret = handle_bulk_shorten(connection, client_ip, json);
        } else if (strcasecmp(method, "POST") == 0 && strncmp(url, "/unlock/", 8) == 0) {
            ret = handle_unlock(connection, client_ip, url, json);
        } else if (strcasecmp(method, "POST") == 0 && strcmp(url, "/api/admin/tokens") == 0) {
            ret = handle_admin_create_token(connection, client_ip, json);
        } else if (strcasecmp(method, "POST") == 0 && strcmp(url, "/api/admin/cleanup") == 0) {
            ret = handle_admin_cleanup(connection, client_ip);
        } else if (strcasecmp(method, "POST") == 0 && strcmp(url, "/api/admin/bulk-action") == 0) {
            ret = handle_admin_bulk_action(connection, client_ip, json);
        } else if (strcasecmp(method, "POST") == 0 && strcmp(url, "/api/admin/restore") == 0) {
            ret = handle_admin_restore(connection, client_ip, json);
        } else if (strcasecmp(method, "POST") == 0 && strcmp(url, "/api/admin/maintenance") == 0) {
            ret = handle_admin_maintenance(connection, client_ip);
        } else if (strcasecmp(method, "POST") == 0 && strcmp(url, "/api/admin/blacklist") == 0) {
            ret = handle_admin_add_blacklist(connection, client_ip, json);
        } else if (strncmp(url, "/api/admin/links/", 17) == 0) {
            ret = handle_admin_update_link(connection, client_ip, url + 17, json);
        } else {
            ret = send_error(connection, MHD_HTTP_NOT_FOUND, "Endpoint not found");
        }
        cJSON_Delete(json);
        return ret;
    }

    if (strcasecmp(method, "GET") == 0 || strcasecmp(method, "HEAD") == 0) {
        return handle_get(connection, url, client_ip, strcasecmp(method, "HEAD") == 0);
    }

    if (strcasecmp(method, "DELETE") == 0) {
        return handle_delete(connection, url, client_ip);
    }

    if (strcasecmp(method, "OPTIONS") == 0) {
        return send_empty_response(connection, MHD_HTTP_NO_CONTENT);
    }

    return send_error(connection, MHD_HTTP_METHOD_NOT_ALLOWED, "Method not allowed");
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
