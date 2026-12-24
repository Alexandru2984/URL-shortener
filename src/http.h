#ifndef HTTP_H
#define HTTP_H

#include <arpa/inet.h>
#include <cjson/cJSON.h>
#include <microhttpd.h>
#include <stddef.h>
#include <sys/socket.h>

#define MAX_URL_LEN 2048U
#define MAX_URL_BUFFER (MAX_URL_LEN + 1U)
#define MAX_SLUG_LEN 32U
#define MAX_SLUG_LENGTH (MAX_SLUG_LEN - 1U)
#define MAX_FULL_URL_LEN 512U

#define ADMIN_RATE_LIMIT 60
#define STATS_RATE_LIMIT 60

// Set by main() from the environment before the daemon starts.
extern const char *g_api_key;
extern const char *g_base_url;
extern int g_public_shorten; // allow creation without a token, behind proof of work

// Everything a response can carry. Unset fields are omitted; the cache policy defaults
// to "no-store" so that nothing private is cached by accident.
struct http_reply {
    const void *data;
    size_t len;
    void *owned;               // same buffer as data when it must be freed after sending
    const char *content_type;
    const char *cache_control;
    const char *etag;
    const char *disposition;
    const char *location;
    const char *retry_after;
    int cross_origin;          // may be embedded by other sites
};

int http_send(struct MHD_Connection *connection, unsigned int status_code,
              const struct http_reply *reply);
int send_owned(struct MHD_Connection *connection, unsigned int status_code, char *text,
               const char *content_type, const char *disposition);
int send_owned_json(struct MHD_Connection *connection, unsigned int status_code, char *json);
int send_json_object(struct MHD_Connection *connection, unsigned int status_code, cJSON *json);
int send_json_response(struct MHD_Connection *connection, unsigned int status_code, const char *json);
int send_error(struct MHD_Connection *connection, unsigned int status_code, const char *message);
int send_empty_response(struct MHD_Connection *connection, unsigned int status_code);
int send_redirect(struct MHD_Connection *connection, unsigned int status_code, const char *location);

void get_client_ip(struct MHD_Connection *connection, char *output, socklen_t output_len);
int scoped_rate_limit(const char *scope, const char *ip, int max_per_min);

int check_admin_api_key(struct MHD_Connection *connection);
const char *request_credential(struct MHD_Connection *connection);
int reject_credentials(struct MHD_Connection *connection, const char *client_ip, const char *target);
// Returns 0 for an authorized admin; otherwise the rejection is already queued in ret_out.
int require_admin(struct MHD_Connection *connection, const char *client_ip, const char *target,
                  int *ret_out);

int is_json_content_type(struct MHD_Connection *connection);
int get_optional_string(cJSON *json, const char *key, size_t max_len, const char **out_val);
int get_optional_int_range(cJSON *json, const char *key, int min_val, int max_val,
                           int default_val, int *out_val);
int json_flag(const cJSON *json, const char *key, int fallback);

#endif
