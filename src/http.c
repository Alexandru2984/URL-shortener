#include "http.h"
#include "db.h"
#include "ratelimit.h"
#include "utils.h"
#include <arpa/inet.h>
#include <ctype.h>
#include <math.h>
#include <openssl/crypto.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#define AUTH_FAILURE_LIMIT 10

static void scoped_key(const char *scope, const char *ip, char *key_out, size_t key_out_len) {
    char client[64];
    rate_limit_client_key(ip, client, sizeof(client));
    snprintf(key_out, key_out_len, "%s:%s", scope, client);
}

int scoped_rate_limit(const char *scope, const char *ip, int max_per_min) {
    if (!ip || !ip[0]) return -1;
    char key[128];
    scoped_key(scope, ip, key, sizeof(key));
    return check_rate_limit(key, max_per_min);
}

// Set by main() from the API_KEY and BASE_URL environment variables.
const char *g_api_key = NULL;
const char *g_base_url = "https://c.micutu.com";
int g_public_shorten = 0;

static void add_response_headers(struct MHD_Response *response, const struct http_reply *reply) {
    const char *cache = reply->cache_control ? reply->cache_control : "no-store, max-age=0";
    MHD_add_response_header(response, "X-Content-Type-Options", "nosniff");
    MHD_add_response_header(response, "X-Frame-Options", "DENY");
    MHD_add_response_header(response, "X-Permitted-Cross-Domain-Policies", "none");
    MHD_add_response_header(response, "Referrer-Policy", "no-referrer");
    MHD_add_response_header(response, "Permissions-Policy", "geolocation=(), microphone=(), camera=()");
    MHD_add_response_header(response, "Cross-Origin-Opener-Policy", "same-origin");
    // Social networks and README badges embed public images from other origins.
    MHD_add_response_header(response, "Cross-Origin-Resource-Policy",
                            reply->cross_origin ? "cross-origin" : "same-origin");
    MHD_add_response_header(response, "Cache-Control", cache);
    MHD_add_response_header(response, "Content-Security-Policy",
                            "default-src 'self'; base-uri 'none'; form-action 'self'; "
                            "frame-ancestors 'none'; object-src 'none'; connect-src 'self'; "
                            "img-src 'self' data:; script-src 'self'; style-src 'self'");
    if (reply->content_type) MHD_add_response_header(response, "Content-Type", reply->content_type);
    if (reply->disposition) MHD_add_response_header(response, "Content-Disposition", reply->disposition);
    if (reply->etag) MHD_add_response_header(response, "ETag", reply->etag);
    if (reply->location) MHD_add_response_header(response, "Location", reply->location);
    if (reply->retry_after) MHD_add_response_header(response, "Retry-After", reply->retry_after);
}

int http_send(struct MHD_Connection *connection, unsigned int status_code,
              const struct http_reply *reply) {
    static const char empty[] = "";
    const void *data = reply->data ? reply->data : empty;
    struct MHD_Response *response = MHD_create_response_from_buffer(
        reply->data ? reply->len : 0, (void *)data,
        reply->owned ? MHD_RESPMEM_MUST_FREE : MHD_RESPMEM_PERSISTENT);
    if (!response) {
        if (reply->owned) free(reply->owned);
        return MHD_NO;
    }
    add_response_headers(response, reply);
    int ret = (int)MHD_queue_response(connection, status_code, response);
    MHD_destroy_response(response);
    return ret;
}

int send_owned(struct MHD_Connection *connection, unsigned int status_code, char *text,
               const char *content_type, const char *disposition) {
    if (!text) return send_error(connection, MHD_HTTP_INTERNAL_SERVER_ERROR, "Could not build the response");
    struct http_reply reply = {
        .data = text, .len = strlen(text), .owned = text,
        .content_type = content_type, .disposition = disposition
    };
    return http_send(connection, status_code, &reply);
}

int send_owned_json(struct MHD_Connection *connection, unsigned int status_code, char *json) {
    return send_owned(connection, status_code, json, "application/json; charset=utf-8", NULL);
}

int send_json_object(struct MHD_Connection *connection, unsigned int status_code, cJSON *json) {
    char *text = json ? cJSON_PrintUnformatted(json) : NULL;
    cJSON_Delete(json);
    return send_owned_json(connection, status_code, text);
}

int send_json_response(struct MHD_Connection *connection, unsigned int status_code,
                       const char *json) {
    char *copy = json ? strdup(json) : NULL;
    if (!copy) return MHD_NO;
    return send_owned_json(connection, status_code, copy);
}

int send_error(struct MHD_Connection *connection, unsigned int status_code, const char *message) {
    cJSON *json = cJSON_CreateObject();
    char *text = json && cJSON_AddStringToObject(json, "error", message) ? cJSON_PrintUnformatted(json) : NULL;
    cJSON_Delete(json);
    if (!text) text = strdup("{\"error\":\"Request failed\"}");
    if (!text) return MHD_NO;
    struct http_reply reply = {
        .data = text, .len = strlen(text), .owned = text,
        .content_type = "application/json; charset=utf-8",
        .retry_after = status_code == MHD_HTTP_TOO_MANY_REQUESTS ? "60" :
                       status_code == MHD_HTTP_SERVICE_UNAVAILABLE ? "2" : NULL
    };
    return http_send(connection, status_code, &reply);
}

int send_empty_response(struct MHD_Connection *connection, unsigned int status_code) {
    struct http_reply reply = {0};
    return http_send(connection, status_code, &reply);
}

int send_redirect(struct MHD_Connection *connection, unsigned int status_code, const char *location) {
    struct http_reply reply = { .location = location };
    return http_send(connection, status_code, &reply);
}

static int api_key_is_configured(void) {
    return g_api_key && g_api_key[0] != '\0';
}

int check_admin_api_key(struct MHD_Connection *connection) {
    if (!api_key_is_configured()) return 0;

    const char *provided = MHD_lookup_connection_value(
        connection, MHD_HEADER_KIND, "X-API-Key");
    if (!provided) return 0;

    size_t expected_len = strlen(g_api_key);
    size_t provided_len = strlen(provided);
    if (expected_len != provided_len) return 0;
    return CRYPTO_memcmp(g_api_key, provided, expected_len) == 0;
}

const char *request_credential(struct MHD_Connection *connection) {
    const char *key = MHD_lookup_connection_value(connection, MHD_HEADER_KIND, "X-API-Key");
    return key ? key : MHD_lookup_connection_value(connection, MHD_HEADER_KIND, "X-Creator-Token");
}

// Every rejected credential goes through here: failures are throttled per client and
// only the first ones in a window are audited, so guessing cannot fill the database.
int reject_credentials(struct MHD_Connection *connection, const char *client_ip,
                              const char *target) {
    char key[128];
    scoped_key("auth-failed", client_ip, key, sizeof(key));
    if (check_rate_limit(key, AUTH_FAILURE_LIMIT) != 0) {
        return send_error(connection, MHD_HTTP_TOO_MANY_REQUESTS, "Too many failed attempts. Wait a minute.");
    }
    (void)record_audit_event("auth.failed", "anonymous", target, client_ip, "Invalid or missing credentials");
    return send_error(connection, MHD_HTTP_UNAUTHORIZED, "Invalid or missing API key");
}

int require_admin(struct MHD_Connection *connection, const char *client_ip, const char *target,
                  int *ret_out) {
    if (!check_admin_api_key(connection)) {
        *ret_out = reject_credentials(connection, client_ip, target);
        return -1;
    }
    if (scoped_rate_limit("admin", client_ip, ADMIN_RATE_LIMIT) != 0) {
        *ret_out = send_error(connection, MHD_HTTP_TOO_MANY_REQUESTS, "Rate limit exceeded");
        return -1;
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

void get_client_ip(struct MHD_Connection *connection, char *output, socklen_t output_len) {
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

int is_json_content_type(struct MHD_Connection *connection) {
    const char *content_type = MHD_lookup_connection_value(
        connection, MHD_HEADER_KIND, "Content-Type");
    const char json_type[] = "application/json";
    size_t json_type_len = sizeof(json_type) - 1U;

    if (!content_type || strncasecmp(content_type, json_type, json_type_len) != 0) return 0;
    return content_type[json_type_len] == '\0' || content_type[json_type_len] == ';' ||
           isspace((unsigned char)content_type[json_type_len]);
}

int get_optional_string(cJSON *json, const char *key, size_t max_len,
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

int get_optional_int_range(cJSON *json, const char *key,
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

int json_flag(const cJSON *json, const char *key, int fallback) {
    const cJSON *item = cJSON_GetObjectItemCaseSensitive(json, key);
    if (cJSON_IsBool(item)) return cJSON_IsTrue(item) ? 1 : 0;
    if (cJSON_IsNumber(item)) return item->valueint != 0;
    return fallback;
}
