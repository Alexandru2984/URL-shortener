#ifndef HTTP_TEST_H
#define HTTP_TEST_H

// Shared by the HTTP test programs: a private server instance and a minimal client.

#include "db.h"
#include "handlers.h"
#include "http.h"
#include "utils.h"
#include <arpa/inet.h>
#include <cjson/cJSON.h>
#include <microhttpd.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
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

struct test_server {
    struct MHD_Daemon *daemon;
    char directory[64];
    char old_directory[512];
};

// Chosen by the system, so several test programs can run at the same time.
static uint16_t test_port;

static struct MHD_Daemon *test_server_start(struct test_server *server, const char *admin_key) {
    memset(server, 0, sizeof(*server));
    snprintf(server->directory, sizeof(server->directory), "/tmp/shortener-http-test.XXXXXX");
    CHECK(getcwd(server->old_directory, sizeof(server->old_directory)) != NULL);
    CHECK(mkdtemp(server->directory) != NULL);
    CHECK(chdir(server->directory) == 0);
    CHECK(mkdir("data", 0700) == 0 && mkdir("logs", 0700) == 0);

    g_api_key = admin_key;
    g_base_url = "https://c.micutu.com";
    CHECK(init_db("data/shortener.db", "test-hmac-analytics-secret") == 0);
    handlers_init();

    struct sockaddr_in listen_addr;
    memset(&listen_addr, 0, sizeof(listen_addr));
    listen_addr.sin_family = AF_INET;
    listen_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    // Same threading model as production.
    server->daemon = MHD_start_daemon(
        MHD_USE_AUTO_INTERNAL_THREAD | MHD_USE_ERROR_LOG, 0, NULL, NULL,
        &handle_request, NULL,
        MHD_OPTION_NOTIFY_COMPLETED, request_completed, NULL,
        MHD_OPTION_THREAD_POOL_SIZE, 4U,
        MHD_OPTION_SOCK_ADDR_LEN, (socklen_t)sizeof(listen_addr),
        (const struct sockaddr *)&listen_addr,
        MHD_OPTION_END);
    CHECK(server->daemon != NULL);
    const union MHD_DaemonInfo *info = server->daemon ? MHD_get_daemon_info(server->daemon, MHD_DAEMON_INFO_BIND_PORT) : NULL;
    CHECK(info != NULL && info->port != 0);
    test_port = info ? info->port : 0;
    return server->daemon;
}

static void test_server_stop(struct test_server *server) {
    static const char *const files[] = {
        "data/shortener.db", "data/shortener.db-wal", "data/shortener.db-shm",
        "logs/access.log", "logs/error.log"
    };
    if (server->daemon) MHD_stop_daemon(server->daemon);
    close_db();
    for (size_t i = 0; i < sizeof(files) / sizeof(files[0]); i++) unlink(files[i]);
    rmdir("data");
    rmdir("logs");
    CHECK(chdir(server->old_directory) == 0);
    rmdir(server->directory);
}

// extra_headers holds complete "Name: value\r\n" lines. Returns the status, or -1.
static int send_raw_request(uint16_t port, const char *method, const char *path,
                            const char *extra_headers, const char *user_agent, const char *json_body,
                            char *response_out, size_t response_out_len) {
    int sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0) return -1;
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (connect(sock, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(sock);
        return -1;
    }

    size_t body_len = json_body ? strlen(json_body) : 0;
    size_t cap = body_len + 4096U;
    char *req = malloc(cap);
    int req_len = req ? snprintf(req, cap,
        "%s %s HTTP/1.1\r\nHost: c.micutu.com\r\nConnection: close\r\nUser-Agent: %s\r\n%s%s"
        "Content-Length: %zu\r\n\r\n%s",
        method, path, user_agent ? user_agent : "curl/8.5.0",
        extra_headers ? extra_headers : "",
        json_body ? "Content-Type: application/json\r\n" : "",
        body_len, json_body ? json_body : "") : -1;
    size_t sent = 0;
    while (req_len > 0 && (size_t)req_len < cap && sent < (size_t)req_len) {
        ssize_t n = send(sock, req + sent, (size_t)req_len - sent, MSG_NOSIGNAL);
        if (n <= 0) break;
        sent += (size_t)n;
    }
    free(req);

    size_t total_read = 0;
    while (total_read + 1U < response_out_len) {
        ssize_t n = recv(sock, response_out + total_read, response_out_len - 1U - total_read, 0);
        if (n <= 0) break;
        total_read += (size_t)n;
    }
    response_out[total_read] = '\0';
    close(sock);

    int status_code = 0;
    return sscanf(response_out, "HTTP/%*d.%*d %d", &status_code) == 1 ? status_code : -1;
}

__attribute__((unused))
static int send_http_request_ex(uint16_t port, const char *method, const char *path,
                                const char *api_key, const char *user_agent, const char *json_body,
                                char *response_out, size_t response_out_len) {
    char header[256] = "";
    if (api_key) snprintf(header, sizeof(header), "X-API-Key: %s\r\n", api_key);
    return send_raw_request(port, method, path, header, user_agent, json_body, response_out, response_out_len);
}

__attribute__((unused))
static int send_http_request(uint16_t port, const char *method, const char *path,
                             const char *api_key, const char *json_body,
                             char *response_out, size_t response_out_len) {
    return send_http_request_ex(port, method, path, api_key, NULL, json_body, response_out, response_out_len);
}

static const char *find_http_body(const char *raw_response) {
    const char *sep = strstr(raw_response, "\r\n\r\n");
    return sep ? sep + 4 : "";
}

// Copies a string field of the JSON body, or "" when it is missing.
__attribute__((unused))
static void json_field(const char *raw_response, const char *key, char *out, size_t out_len) {
    cJSON *json = cJSON_Parse(find_http_body(raw_response));
    const char *value = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(json, key));
    snprintf(out, out_len, "%s", value ? value : "");
    cJSON_Delete(json);
}

#endif
