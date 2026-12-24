#include "http_test.h"
#include "extras.h"
#include "pow.h"
#include "qr.h"
#include "threats.h"
#include "web.h"
#include <openssl/evp.h>
#include <utime.h>

#define ADMIN_KEY "test-admin-master-key-0123456789abcdef"

static char resp[262144];

// Every scenario uses its own address, so rate limits do not leak between them.
static int request(const char *method, const char *path, const char *ip, const char *header, const char *body) {
    char headers[512];
    snprintf(headers, sizeof(headers), "X-Real-IP: %s\r\n%s%s", ip, header ? header : "", header ? "\r\n" : "");
    return send_raw_request(test_port, method, path, headers, NULL, body, resp, sizeof(resp));
}

static int has(const char *text) {
    return strstr(resp, text) != NULL;
}

static void solve(const char *challenge, int bits, char solution[24]) {
    for (unsigned long n = 0;; n++) {
        char input[192];
        unsigned char digest[EVP_MAX_MD_SIZE];
        unsigned int len = 0;
        snprintf(solution, 24U, "%lu", n);
        int input_len = snprintf(input, sizeof(input), "%s:%s", challenge, solution);
        EVP_Digest(input, (size_t)input_len, digest, &len, EVP_sha256(), NULL);
        int zeros = 0;
        while (zeros < bits && !((digest[zeros / 8] >> (7 - zeros % 8)) & 1)) zeros++;
        if (zeros == bits) return;
    }
}

// Appends a freshly solved challenge to a JSON object given without its closing brace.
static void with_proof(const char *open_object, char *out, size_t out_len) {
    char challenge[POW_CHALLENGE_LEN];
    char solution[24];
    int bits = 0;
    CHECK(pow_issue(challenge, sizeof(challenge), &bits) == 0);
    solve(challenge, bits, solution);
    snprintf(out, out_len, "%s,\"pow\":{\"challenge\":\"%s\",\"solution\":\"%s\"}}", open_object, challenge, solution);
}

static void test_public_creation(void) {
    char body[1024];
    const char *ip = "198.51.100.10";
    CHECK(request("POST", "/shorten", ip, NULL, "{\"url\":\"https://example.test/a\"}") == 401);

    g_public_shorten = 1;
    CHECK(request("POST", "/shorten", ip, NULL, "{\"url\":\"https://example.test/a\"}") == 428);
    CHECK(has("\"challenge\"") && has("\"bits\""));
    CHECK(request("POST", "/shorten", ip, "X-API-Key: wrong", "{\"url\":\"https://example.test/a\"}") == 401);

    with_proof("{\"url\":\"https://example.test/a\",\"slug_style\":\"words\"", body, sizeof(body));
    CHECK(request("POST", "/shorten", ip, NULL, body) == 201);
    char slug[40];
    char token[64];
    json_field(resp, "slug", slug, sizeof(slug));
    json_field(resp, "manage_token", token, sizeof(token));
    CHECK(strlen(token) == 32U && strchr(slug, '-') != NULL);
    CHECK((link_flags(slug) & LINK_PUBLIC) != 0);
    // A solution works once
    CHECK(request("POST", "/shorten", ip, NULL, body) == 428);

    // Routing, tags and bulk creation stay behind a token
    CHECK(request("POST", "/shorten", ip, NULL, "{\"url\":\"https://example.test/a\",\"mobile_url\":\"https://evil.test/\"}") == 403);
    CHECK(request("POST", "/shorten", ip, NULL, "{\"url\":\"https://example.test/a\",\"tags\":\"bio-x\"}") == 403);
    CHECK(request("POST", "/api/bulk/shorten", ip, NULL, "{\"links\":[{\"url\":\"https://example.test/a\"}]}") == 401);

    // Anonymous links always end within a year, also after an update by the owner
    char path[96];
    char header[96];
    snprintf(path, sizeof(path), "/api/manage/%s", slug);
    snprintf(header, sizeof(header), "X-Manage-Token: %s", token);
    CHECK(request("GET", path, ip, header, NULL) == 200 && !has("\"expires_at\":null"));
    CHECK(request("PATCH", path, ip, header, "{\"ttl_hours\":0}") == 200 && !has("\"expires_at\":null"));
    CHECK(request("PATCH", path, ip, header, "{\"mobile_url\":\"https://evil.test/\"}") == 403);

    // Tampered and expired challenges
    CHECK(pow_verify("9999999999.0000000000000000.00000000000000000000000000000000", "1") != 0);
    CHECK(pow_verify("", "") != 0 && pow_verify(NULL, NULL) != 0);
    g_public_shorten = 0;
}

static void test_management(void) {
    const char *ip = "198.51.100.20";
    CHECK(request("POST", "/shorten", ip, "X-API-Key: " ADMIN_KEY,
                  "{\"url\":\"https://example.test/old\",\"custom_slug\":\"managed\",\"mobile_url\":\"https://m.example.test/\",\"title\":\"First\"}") == 201);
    char token[64];
    char header[96];
    json_field(resp, "manage_token", token, sizeof(token));
    snprintf(header, sizeof(header), "X-Manage-Token: %s", token);

    CHECK(request("GET", "/api/manage/managed", ip, NULL, NULL) == 403);
    CHECK(request("GET", "/api/manage/managed", ip, "X-Manage-Token: wrong", NULL) == 403);
    CHECK(request("PATCH", "/api/manage/managed", ip, header, "{\"url\":\"https://example.test/new\"}") == 200);
    CHECK(has("https://example.test/new") && has("https://m.example.test/") && has("\"title\":\"First\""));
    CHECK(request("PATCH", "/api/manage/managed", ip, header, "{\"url\":\"http://127.0.0.1/\"}") == 400);
    CHECK(request("GET", "/managed", ip, NULL, NULL) == 302 && has("Location: https://example.test/new"));

    // The owner may pause a link, but cannot undo a decision of the operator
    CHECK(request("PATCH", "/api/manage/managed", ip, header, "{\"is_active\":false}") == 200);
    CHECK(request("GET", "/managed", ip, NULL, NULL) == 410);
    CHECK(request("PATCH", "/api/manage/managed", ip, header, "{\"is_active\":true}") == 200);
    CHECK(request("POST", "/api/admin/bulk-action", ip, "X-API-Key: " ADMIN_KEY, "{\"action\":\"disable\",\"slugs\":[\"managed\"]}") == 200);
    CHECK(request("PATCH", "/api/manage/managed", ip, header, "{\"is_active\":true}") == 403);
    CHECK(request("GET", "/managed", ip, NULL, NULL) == 410);
    CHECK(request("DELETE", "/api/manage/managed", ip, header, NULL) == 200);
    CHECK(request("GET", "/managed", ip, NULL, NULL) == 404);
}

static void test_notes(void) {
    const char *ip = "198.51.100.30";
    const char *note = "{\"ciphertext\":\"AAAAAAAAAAAAAAAA.BBBBBBBBBBBBBBBBBBBBBBBB\",\"ttl_hours\":1}";
    CHECK(request("POST", "/api/notes", ip, NULL, note) == 401);
    CHECK(request("POST", "/api/notes", ip, "X-API-Key: " ADMIN_KEY, "{\"ciphertext\":\"plain text\"}") == 400);
    CHECK(request("POST", "/api/notes", ip, "X-API-Key: " ADMIN_KEY, note) == 201);
    char id[40];
    char path[96];
    json_field(resp, "id", id, sizeof(id));
    CHECK(strlen(id) == 22U);

    // Opening the page, as chat previews do, must not use up the note
    snprintf(path, sizeof(path), "/n/%s", id);
    CHECK(request("GET", path, ip, NULL, NULL) == 200 && !has("BBBB"));
    snprintf(path, sizeof(path), "/api/notes/%s/open", id);
    CHECK(request("GET", path, ip, NULL, NULL) == 404);
    CHECK(request("POST", path, ip, NULL, "{}") == 200 && has("BBBBBBBB"));
    CHECK(request("POST", path, ip, NULL, "{}") == 410);
}

static void test_reports(void) {
    const char *admin = "X-API-Key: " ADMIN_KEY;
    CHECK(request("POST", "/shorten", "198.51.100.40", admin, "{\"url\":\"https://example.test/bad\",\"custom_slug\":\"bad-link\"}") == 201);
    const char *report = "{\"slug\":\"bad-link\",\"reason\":\"phishing\",\"details\":\"Fake login\"}";
    CHECK(request("POST", "/api/report", "198.51.100.41", NULL, report) == 201);
    CHECK(request("POST", "/api/report", "198.51.100.41", NULL, report) == 201); // repeated, stored once
    CHECK(request("POST", "/api/report", "198.51.100.42", NULL, report) == 201);
    CHECK(request("POST", "/api/report", "198.51.100.42", NULL, "{\"slug\":\"bad-link\",\"reason\":\"boring\"}") == 400);
    CHECK(request("POST", "/api/report", "198.51.100.42", NULL, "{\"slug\":\"missing\",\"reason\":\"spam\"}") == 404);
    CHECK(request("GET", "/api/admin/reports", "198.51.100.40", NULL, NULL) == 401);
    CHECK(request("GET", "/api/admin/reports", "198.51.100.40", admin, NULL) == 200);
    cJSON *list = cJSON_Parse(find_http_body(resp));
    CHECK(cJSON_GetArraySize(list) == 2);
    char path[64];
    const cJSON *id = cJSON_GetObjectItem(cJSON_GetArrayItem(list, 0), "id");
    snprintf(path, sizeof(path), "/api/admin/reports/%d", id ? id->valueint : 0);
    cJSON_Delete(list);
    CHECK(request("POST", path, "198.51.100.40", admin, "{\"action\":\"disable\"}") == 200);
    CHECK(request("POST", path, "198.51.100.40", admin, "{\"action\":\"dismiss\"}") == 404);
    CHECK(request("GET", "/bad-link", "198.51.100.40", NULL, NULL) == 410);
    CHECK((link_flags("bad-link") & LINK_LOCKED) != 0);
}

static void write_list(const char *text, time_t modified) {
    FILE *file = fopen("threats.txt", "w");
    CHECK(file != NULL);
    if (!file) return;
    fputs(text, file);
    fclose(file);
    struct utimbuf times = { modified, modified };
    CHECK(utime("threats.txt", &times) == 0);
}

static void test_threats(void) {
    const char *admin = "X-API-Key: " ADMIN_KEY;
    const char *ip = "198.51.100.90";
    char body[1024];

    // Links that exist before their destination is listed: one by a token holder, one anonymous
    CHECK(request("POST", "/shorten", ip, admin, "{\"url\":\"https://login.phish.test/a\",\"custom_slug\":\"owned\"}") == 201);
    g_public_shorten = 1;
    with_proof("{\"url\":\"https://login.phish.test/b\",\"custom_slug\":\"anonymous\"", body, sizeof(body));
    CHECK(request("POST", "/shorten", ip, NULL, body) == 201);
    char token[64];
    char header[96];
    json_field(resp, "manage_token", token, sizeof(token));
    snprintf(header, sizeof(header), "X-Manage-Token: %s", token);

    CHECK(request("POST", "/api/check", ip, NULL, "{\"host\":\"phish.test\"}") == 200);
    CHECK(has("\"listed\":false") && has("\"known_sites\":0") && has("\"list_updated_at\":null"));
    CHECK(threats_init("missing.txt") == -1);

    write_list("# comment\r\nPhish.TEST\r\nnodots\n.bad\nwith space.test\n203.0.113.9\nshop.example.test\n", 1700000000);
    CHECK(threats_init("threats.txt") == 3 && threats_count() == 3 && threats_updated_at() == 1700000000);
    CHECK(is_threat_host("phish.test", NULL, 0) && is_threat_host("a.b.PHISH.test.", NULL, 0));
    CHECK(!is_threat_host("notphish.test", NULL, 0) && !is_threat_host("test", NULL, 0) && !is_threat_host("", NULL, 0));
    CHECK(!is_threat_host("example.test", NULL, 0) && is_threat_url("https://shop.example.test:8443/x"));
    CHECK(is_threat_url("http://203.0.113.9/") && !is_threat_url("http://203.0.113.90/") && !is_threat_url("phish.test"));

    CHECK(request("POST", "/api/check", ip, NULL, "{\"host\":\"login.phish.test\"}") == 200);
    CHECK(has("\"listed\":true") && has("\"matched\":\"phish.test\"") && has("\"list_updated_at\":\"2023-11-14T22:13:20Z\""));
    CHECK(request("POST", "/api/check", ip, NULL, "{\"host\":\"bit.ly\"}") == 200 && has("\"shortener\":true"));
    CHECK(request("POST", "/api/check", ip, NULL, "{\"host\":\"a/b\"}") == 400);
    CHECK(request("POST", "/api/check", ip, NULL, "{}") == 400);

    // New links to a listed site are refused for everyone, in every destination field
    CHECK(request("POST", "/shorten", ip, admin, "{\"url\":\"https://PHISH.test/\"}") == 400 && has("phishing"));
    CHECK(request("POST", "/shorten", ip, admin, "{\"url\":\"https://ok.test/\",\"mobile_url\":\"https://phish.test/\"}") == 400);

    // Existing links: the anonymous one stops, the other one is reported and keeps working
    CHECK(request("GET", "/anonymous", ip, NULL, NULL) == 403 && !has("Location:"));
    CHECK(request("GET", "/owned", ip, NULL, NULL) == 302);
    CHECK(request("GET", "/owned+", ip, NULL, NULL) == 200 && has("reported as a phishing site") && has("This site is listed"));
    CHECK(report_threat_links() == 2);
    CHECK(report_threat_links() == 0);
    CHECK(request("GET", "/api/admin/reports", ip, admin, NULL) == 200 && has("login.phish.test is on the phishing list"));

    // Anonymous visitors cannot hide a destination behind an address or another shortener,
    // neither at creation nor later from the settings page
    with_proof("{\"url\":\"https://bit.ly/abc\"", body, sizeof(body));
    CHECK(request("POST", "/shorten", ip, NULL, body) == 403 && has("shorteners"));
    with_proof("{\"url\":\"http://8.8.8.8/login\"", body, sizeof(body));
    CHECK(request("POST", "/shorten", ip, NULL, body) == 403);
    CHECK(request("PATCH", "/api/manage/anonymous", ip, header, "{\"url\":\"https://www.tinyurl.com/x\"}") == 403);
    CHECK(request("PATCH", "/api/manage/anonymous", ip, header, "{\"url\":\"https://phish.test/\"}") == 400);
    CHECK(request("PATCH", "/api/manage/anonymous", ip, header, "{\"url\":\"https://fine.test/\"}") == 200);
    CHECK(request("GET", "/anonymous", ip, NULL, NULL) == 302);
    CHECK(request("POST", "/shorten", ip, admin, "{\"url\":\"https://bit.ly/abc\"}") == 201);
    g_public_shorten = 0;

    // A changed file is picked up; an unusable one keeps the previous names
    CHECK(threats_refresh() == 0);
    write_list("other.test\n", 1700000100);
    CHECK(threats_refresh() == 1 && threats_count() == 1 && !is_threat_host("phish.test", NULL, 0));
    write_list("", 1700000200);
    CHECK(threats_refresh() == 0 && threats_count() == 1 && is_threat_host("other.test", NULL, 0));
    CHECK(request("GET", "/metrics", ip, admin, NULL) == 200 && has("shortener_phishing_domains 1"));
    unlink("threats.txt");
}

static void test_private_stats(void) {
    const char *ip = "198.51.100.50";
    CHECK(request("POST", "/shorten", ip, "X-API-Key: " ADMIN_KEY, "{\"url\":\"https://example.test/s\",\"custom_slug\":\"quiet\",\"stats_private\":true}") == 201);
    char token[64];
    char header[96];
    json_field(resp, "manage_token", token, sizeof(token));
    snprintf(header, sizeof(header), "X-Manage-Token: %s", token);
    CHECK(request("GET", "/quiet", ip, NULL, NULL) == 302);
    CHECK(request("GET", "/api/stats/quiet", ip, NULL, NULL) == 403);
    CHECK(request("GET", "/api/stats/quiet/export.csv", ip, NULL, NULL) == 403);
    CHECK(request("GET", "/api/inspect/quiet", ip, NULL, NULL) == 200 && has("\"total_visits\":null"));
    CHECK(request("GET", "/badge/quiet.svg", ip, NULL, NULL) == 200 && !has("visits"));
    CHECK(request("GET", "/api/stats/quiet?days=7", ip, header, NULL) == 200);
    CHECK(has("\"total_visits\":1") && has("\"weekly\":[") && has("\"range_days\":7"));
    CHECK(request("GET", "/api/stats/quiet?days=0", ip, header, NULL) == 400);
}

static void test_images(void) {
    const char *ip = "198.51.100.60";
    CHECK(request("POST", "/shorten", ip, "X-API-Key: " ADMIN_KEY, "{\"url\":\"https://example.test/q\",\"custom_slug\":\"pic\"}") == 201);
    CHECK(request("GET", "/qr/pic.png?size=300&ecc=H", ip, NULL, NULL) == 200 && has("Content-Type: image/png"));
    CHECK(has("Cache-Control: public"));
    CHECK(request("GET", "/qr/pic.svg?shape=dots&fg=%22%3E%3Cscript&download=1", ip, NULL, NULL) == 200);
    CHECK(!has("<script") && has("attachment; filename=\"qr-pic.svg\""));
    CHECK(request("GET", "/qr/none.svg", ip, NULL, NULL) == 404);
    CHECK(request("GET", "/qr/pic.gif", ip, NULL, NULL) == 400);
    CHECK(request("POST", "/api/qr", ip, NULL, "{\"text\":\"WIFI:T:WPA;S:Home;P:secret;;\",\"format\":\"svg\"}") == 200);
    CHECK(has("Cache-Control: no-store"));
    CHECK(request("POST", "/api/qr", ip, NULL, "{\"text\":\"\"}") == 400);
    CHECK(request("GET", "/badge/pic.svg?label=%3Cb%3E", ip, NULL, NULL) == 200 && has("&lt;b&gt;"));
    CHECK(request("GET", "/og.png", ip, NULL, NULL) == 200 && has("Content-Type: image/png"));
    CHECK(request("GET", "/icon-512.png", ip, NULL, NULL) == 200);

    struct qr_code qr;
    char text[900];
    memset(text, 'a', sizeof(text) - 1U);
    text[858] = '\0';
    CHECK(qr_encode(text, QR_ECC_L, &qr) == 0 && qr.size == QR_MAX_SIZE);
    text[858] = 'a';
    text[859] = '\0';
    CHECK(qr_encode(text, QR_ECC_L, &qr) != 0);
    CHECK(qr_encode("", QR_ECC_L, &qr) != 0);
}

static void test_pages(void) {
    static const char *const pages[] = { "/", "/qr-code-generator", "/secret-note", "/link-checker", "/docs", "/privacy", "/rules", "/links", "/admin" };
    for (size_t i = 0; i < sizeof(pages) / sizeof(pages[0]); i++) {
        CHECK(request("GET", pages[i], "198.51.100.70", NULL, NULL) == 200);
        CHECK(has("<!doctype html>") && has("<h1>") && has("rel=\"canonical\"") && has("og:image") && !has("{{"));
    }
    CHECK(has("content=\"noindex, nofollow\""));
    CHECK(request("GET", "/sitemap.xml", "198.51.100.70", NULL, NULL) == 200 && has("/qr-code-generator</loc>"));
    CHECK(request("GET", "/openapi.json", "198.51.100.70", NULL, NULL) == 200);
    cJSON *spec = cJSON_Parse(find_http_body(resp));
    CHECK(cJSON_GetObjectItem(spec, "paths") != NULL);
    cJSON_Delete(spec);
    CHECK(request("GET", "/manifest.json", "198.51.100.70", NULL, NULL) == 200);
    cJSON *manifest = cJSON_Parse(find_http_body(resp));
    CHECK(cJSON_GetObjectItem(manifest, "share_target") != NULL);
    cJSON_Delete(manifest);
    CHECK(request("GET", "/bio/nobody", "198.51.100.70", NULL, NULL) == 404);
    CHECK(request("GET", "/no-such-link", "198.51.100.70", NULL, NULL) == 404 && has("Nothing at this address"));

    // Versioned assets are cached for good, others are revalidated
    const struct web_asset *css = web_asset_find("css/site.css");
    CHECK(css != NULL);
    char path[96];
    char header[64];
    snprintf(path, sizeof(path), "/assets/css/site.css?v=%s", css ? css->version : "");
    snprintf(header, sizeof(header), "If-None-Match: \"%s\"", css ? css->version : "");
    CHECK(request("GET", path, "198.51.100.70", NULL, NULL) == 200 && has("immutable"));
    CHECK(request("GET", "/assets/css/site.css", "198.51.100.70", header, NULL) == 304);
    CHECK(request("GET", "/assets/pages/admin.html", "198.51.100.70", NULL, NULL) == 404);
    CHECK(request("GET", "/assets/../src/main.c", "198.51.100.70", NULL, NULL) == 404);

    // Titles are escaped wherever a page shows them
    CHECK(request("POST", "/shorten", "198.51.100.71", "X-API-Key: " ADMIN_KEY,
                  "{\"url\":\"https://example.test/x?a=\\\"><script>alert(1)</script>\",\"custom_slug\":\"xss\",\"title\":\"<img src=x>\",\"tags\":\"bio-xss\"}") != 401);
    CHECK(request("POST", "/shorten", "198.51.100.71", "X-API-Key: " ADMIN_KEY,
                  "{\"url\":\"https://example.test/y\",\"custom_slug\":\"xss2\",\"title\":\"<img src=x>\",\"tags\":\"bio-xss\"}") == 201);
    CHECK(request("GET", "/p/xss2", "198.51.100.71", NULL, NULL) == 200 && !has("<img src=x>") && has("&lt;img src=x&gt;"));
    CHECK(request("GET", "/bio/xss", "198.51.100.71", NULL, NULL) == 200 && !has("<img src=x>"));
}

static void test_misc_api(void) {
    const char *ip = "198.51.100.80";
    CHECK(request("GET", "/api/slug?value=My%20New%20Name", ip, NULL, NULL) == 200 && has("\"my-new-name\"") && has("\"available\":true"));
    CHECK(request("GET", "/api/slug?value=admin", ip, NULL, NULL) == 200 && has("\"available\":false"));
    CHECK(request("GET", "/api/slug?value=manage", ip, NULL, NULL) == 200 && has("\"available\":false"));

    // Failed credentials are throttled per client
    int last = 0;
    for (int i = 0; i < 12; i++) last = request("GET", "/api/admin/links", "198.51.100.81", "X-API-Key: guess", NULL);
    CHECK(last == 429 && has("Retry-After: 60"));
    CHECK(request("GET", "/api/admin/links", "198.51.100.82", "X-API-Key: " ADMIN_KEY, NULL) == 200);

    // A snapshot larger than the normal body limit is accepted from the administrator only
    size_t size = 200000;
    char *big = malloc(size);
    CHECK(big != NULL);
    if (big) {
        size_t pos = (size_t)snprintf(big, size, "{\"links\":[");
        for (int i = 0; i < 1500; i++) {
            pos += (size_t)snprintf(big + pos, size - pos, "%s{\"slug\":\"bulk-%d\",\"url\":\"https://example.test/restore/%d\",\"title\":\"Restored link\"}", i ? "," : "", i, i);
        }
        snprintf(big + pos, size - pos, "]}");
        CHECK(request("POST", "/api/admin/restore", "198.51.100.83", "X-API-Key: " ADMIN_KEY, big) == 200 && has("\"restored\":1500"));
        CHECK(request("POST", "/api/admin/restore", "198.51.100.84", NULL, big) == 413);
        free(big);
    }

    // A password-protected link to a domain blocked later must not reveal it
    CHECK(request("POST", "/shorten", ip, "X-API-Key: " ADMIN_KEY, "{\"url\":\"https://later-blocked.test/\",\"custom_slug\":\"locked-bad\",\"password\":\"pw\"}") == 201);
    CHECK(request("GET", "/locked-bad", ip, NULL, NULL) == 200 && !has("later-blocked"));
    CHECK(request("POST", "/unlock/locked-bad", ip, NULL, "{\"password\":\"no\"}") == 401);
    CHECK(request("POST", "/api/admin/blacklist", ip, "X-API-Key: " ADMIN_KEY, "{\"pattern\":\"later-blocked.test\"}") == 201);
    CHECK(request("POST", "/unlock/locked-bad", ip, NULL, "{\"password\":\"pw\"}") == 403 && !has("https://later-blocked"));
}

// Copies the text between a marker and a terminator, for every occurrence of the marker.
static const char *next_text(const char *from, const char *marker, const char *end, char *out, size_t out_len) {
    const char *start = strstr(from, marker);
    const char *stop = start ? strstr(start + strlen(marker), end) : NULL;
    if (!stop) return NULL;
    start += strlen(marker);
    snprintf(out, out_len, "%.*s", (int)(stop - start), start);
    return stop;
}

static void test_translations_complete(void) {
    char text[512];
    const struct web_asset *romanian = web_asset_find("js/ro.js");
    CHECK(romanian != NULL);
    const char *catalog = romanian ? (const char *)romanian->data : "";
    int in_pages = 0;
    int in_scripts = 0;
    for (size_t i = 0; i < k_web_asset_count; i++) {
        const struct web_asset *asset = &k_web_assets[i];
        const char *cursor = (const char *)asset->data;
        if (strncmp(asset->name, "pages/", 6) == 0) {
            while ((cursor = next_text(cursor, "{{_", "}}", text, sizeof(text))) != NULL) {
                if (tr(LANG_RO, text) == text) fprintf(stderr, "%s: no Romanian for \"%s\"\n", asset->name, text);
                CHECK(tr(LANG_RO, text) != text);
                in_pages++;
            }
        } else if (strncmp(asset->name, "js/", 3) == 0 && asset != romanian) {
            while ((cursor = next_text(cursor, "t('", "'", text, sizeof(text))) != NULL) {
                char entry[600];
                // "toast('...", "unshift('..." and other calls that end in t( are not translations.
                const char *call = cursor - strlen(text) - 3;
                if (call > (const char *)asset->data && (call[-1] == '.' || (call[-1] >= 'a' && call[-1] <= 'z')) &&
                    strncmp(call - 4, "App.", 4) != 0) continue;
                snprintf(entry, sizeof(entry), "\n    '%s': '", text);
                if (!strstr(catalog, entry)) fprintf(stderr, "%s: no Romanian for \"%s\"\n", asset->name, text);
                CHECK(strstr(catalog, entry) != NULL);
                in_scripts++;
            }
        }
    }
    CHECK(in_pages > 200 && in_scripts > 100);

    // A value that the English text uses must appear once more, in the translation.
    for (const char *line = catalog; (line = next_text(line, "\n    '", "\n", text, sizeof(text))) != NULL;) {
        for (char digit = '0'; digit <= '2'; digit++) {
            char mark[4] = { '{', digit, '}', '\0' };
            const char *first = strstr(text, mark);
            const char *second = first ? strstr(first + 3, mark) : NULL;
            CHECK(!first || (second && !strstr(second + 3, mark)));
        }
    }

    CHECK(lang_from_header("ro-RO,ro;q=0.9,en-US;q=0.8,en;q=0.7") == LANG_RO && lang_from_header("ro") == LANG_RO);
    CHECK(lang_from_header("de-DE, RO;q=0.8, en;q=0.5") == LANG_RO);
    CHECK(lang_from_header("en-US,en;q=0.9,ro;q=0.8") == LANG_EN && lang_from_header("de,fr") == LANG_EN);
    CHECK(lang_from_header("roh,rom") == LANG_EN && lang_from_header("") == LANG_EN && lang_from_header(NULL) == LANG_EN);
    CHECK(lang_from_header(",,;;,-ro, ,") == LANG_EN);
}

static void test_romanian_pages(void) {
    static const char *const pages[] = { "/ro", "/ro/generator-cod-qr", "/ro/mesaj-secret", "/ro/verificare-link",
                                         "/ro/confidentialitate", "/ro/reguli", "/ro/linkuri" };
    const char *ip = "198.51.100.90";
    for (size_t i = 0; i < sizeof(pages) / sizeof(pages[0]); i++) {
        CHECK(request("GET", pages[i], ip, NULL, NULL) == 200 && has("<html lang=\"ro\">") && has("/assets/js/ro.js?v="));
        CHECK(!has("{{") && !has(">Shorten<") && !has(">Privacy<"));
    }
    CHECK(request("GET", "/ro", ip, NULL, NULL) == 200 && has("<link rel=\"canonical\" href=\"https://c.micutu.com/ro\">"));
    CHECK(has("hreflang=\"en\" href=\"https://c.micutu.com/\">") && has("hreflang=\"ro\" href=\"https://c.micutu.com/ro\">"));
    CHECK(has("https://c.micutu.com/og-ro.png") && has("href=\"/ro/manifest.json\""));
    // An indexed address has one language, whatever the browser prefers.
    CHECK(request("GET", "/", ip, "Accept-Language: ro", NULL) == 200 && has("<html lang=\"en\">") && has("hreflang=\"ro\"") && !has("js/ro.js"));
    CHECK(request("GET", "/docs", ip, "Accept-Language: ro", NULL) == 200 && has("<html lang=\"en\">") && !has("hreflang"));
    CHECK(request("GET", "/og-ro.png", ip, NULL, NULL) == 200);
    CHECK(request("GET", "/ro/manifest.json", ip, NULL, NULL) == 200 && has("\"start_url\": \"/ro\"") && has("Linkuri scurte"));
    cJSON *manifest = cJSON_Parse(find_http_body(resp));
    CHECK(manifest != NULL);
    cJSON_Delete(manifest);
    CHECK(request("GET", "/sitemap.xml", ip, NULL, NULL) == 200 && has("<loc>https://c.micutu.com/ro/verificare-link</loc>") && !has("/links<") && !has("/admin"));

    // Pages of a link follow the browser, or an explicit choice.
    CHECK(request("POST", "/shorten", ip, "X-API-Key: " ADMIN_KEY, "{\"url\":\"https://example.test/x\",\"custom_slug\":\"both\",\"password\":\"pw\"}") == 201);
    CHECK(request("GET", "/both", ip, "Accept-Language: ro-RO", NULL) == 200 && has("Acest link are parol") && has("href=\"?lang=en\""));
    CHECK(request("GET", "/both?lang=en", ip, "Accept-Language: ro-RO", NULL) == 200 && has("This link has a password"));
    CHECK(request("GET", "/both", ip, NULL, NULL) == 200 && has("This link has a password") && has("href=\"?lang=ro\""));
    CHECK(request("GET", "/ro/inspect/both", ip, NULL, NULL) == 200 && has("E nevoie de parol"));
    CHECK(request("GET", "/ro/stats/both", ip, NULL, NULL) == 200 && has("Statistici pentru /both"));
    CHECK(request("GET", "/ro/manage/both", ip, NULL, NULL) == 200 && has("<html lang=\"ro\">"));
    CHECK(request("GET", "/ro/stats/both?lang=en", ip, NULL, NULL) == 302 && has("Location: https://c.micutu.com/stats/both?lang=en"));
    CHECK(request("GET", "/ro/linkuri?lang=en", ip, NULL, NULL) == 302 && has("Location: https://c.micutu.com/links?lang=en"));

    // Nothing else exists under /ro, and the names are not available for links.
    CHECK(request("GET", "/ro/both", ip, NULL, NULL) == 404 && has("Nu e nimic"));
    CHECK(request("GET", "/ro/stats/", ip, NULL, NULL) == 404);
    CHECK(request("GET", "/ro/stats/a%2F..%2Fb?lang=en", ip, NULL, NULL) == 404);
    CHECK(request("GET", "/ro/api/trends", ip, NULL, NULL) == 404);
    CHECK(request("POST", "/shorten", ip, "X-API-Key: " ADMIN_KEY, "{\"url\":\"https://example.test/x\",\"custom_slug\":\"ro\"}") == 409 ||
          has("invalid or reserved"));
    CHECK(request("POST", "/shorten", ip, "X-API-Key: " ADMIN_KEY, "{\"url\":\"https://example.test/x\",\"custom_slug\":\"rules\"}") == 409 ||
          has("invalid or reserved"));
}

static int report_from(const char *slug, const char *ip) {
    char body[96];
    snprintf(body, sizeof(body), "{\"slug\":\"%s\",\"reason\":\"phishing\"}", slug);
    return request("POST", "/api/report", ip, NULL, body);
}

static void test_reported_public_links(void) {
    const char *ip = "198.51.100.95";
    char body[1024];
    char path[64];
    char slug[40];
    char locked[40];
    g_public_shorten = 1;
    with_proof("{\"url\":\"https://example.test/reported\"", body, sizeof(body));
    CHECK(request("POST", "/shorten", ip, NULL, body) == 201);
    json_field(resp, "slug", slug, sizeof(slug));
    with_proof("{\"url\":\"https://example.test/locked\",\"password\":\"pw\"", body, sizeof(body));
    CHECK(request("POST", "/shorten", ip, NULL, body) == 201);
    json_field(resp, "slug", locked, sizeof(locked));
    g_public_shorten = 0;

    snprintf(path, sizeof(path), "/%s", slug);
    CHECK(request("GET", path, ip, NULL, NULL) == 302);

    // One report: the destination and a warning come first, and one network counts once.
    CHECK(report_from(slug, "203.0.113.1") == 201 && report_from(slug, "203.0.113.1") == 201);
    CHECK(public_link_reports(slug) == 1);
    char metric[48];
    snprintf(metric, sizeof(metric), "\nshortener_open_reports %d\n", open_reports_count());
    CHECK(open_reports_count() > 0 && request("GET", "/metrics", ip, "X-API-Key: " ADMIN_KEY, NULL) == 200 && has(metric));
    CHECK(request("GET", path, ip, NULL, NULL) == 200 && has("Someone reported this link") && has("Continue anyway"));
    snprintf(path, sizeof(path), "/%s?direct=1", slug);
    CHECK(request("GET", path, ip, "Sec-Fetch-Site: same-origin", NULL) == 302);
    // Sharing the confirmed address does not skip the warning.
    CHECK(request("GET", path, ip, "Sec-Fetch-Site: cross-site", NULL) == 200 && has("Someone reported this link"));
    CHECK(request("GET", path, ip, "Sec-Fetch-Site: none", NULL) == 200);

    // Three networks: closed for everyone, also behind a password.
    CHECK(report_from(slug, "203.0.113.2") == 201 && report_from(slug, "203.0.113.3") == 201);
    CHECK(request("GET", path, ip, "Sec-Fetch-Site: same-origin", NULL) == 403 && has("This link is paused") && !has("example.test/reported"));
    for (int i = 1; i <= 3; i++) {
        char reporter[24];
        snprintf(reporter, sizeof(reporter), "203.0.113.%d", i);
        CHECK(report_from(locked, reporter) == 201);
    }
    snprintf(path, sizeof(path), "/unlock/%s", locked);
    CHECK(request("POST", path, ip, NULL, "{\"password\":\"pw\"}") == 403 && !has("example.test/locked"));

    // Once the operator dismisses the reports the link works again.
    CHECK(request("GET", "/api/admin/reports", ip, "X-API-Key: " ADMIN_KEY, NULL) == 200);
    cJSON *list = cJSON_Parse(find_http_body(resp));
    const cJSON *item = NULL;
    cJSON_ArrayForEach(item, list) {
        const char *reported = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(item, "slug"));
        if (reported && strcmp(reported, slug) == 0) CHECK(report_resolve(cJSON_GetObjectItemCaseSensitive(item, "id")->valueint, 0) == 0);
    }
    cJSON_Delete(list);
    snprintf(path, sizeof(path), "/%s", slug);
    CHECK(request("GET", path, ip, NULL, NULL) == 302);

    // Links made with a token are only listed for the operator.
    CHECK(request("POST", "/shorten", ip, "X-API-Key: " ADMIN_KEY, "{\"url\":\"https://example.test/mine\",\"custom_slug\":\"trusted\"}") == 201);
    for (int i = 1; i <= 3; i++) {
        char reporter[24];
        snprintf(reporter, sizeof(reporter), "203.0.113.%d", 10 + i);
        CHECK(report_from("trusted", reporter) == 201);
    }
    CHECK(public_link_reports("trusted") == 0 && request("GET", "/trusted", ip, NULL, NULL) == 302);
}

int main(void) {
    struct test_server server;
    test_translations_complete();
    if (test_server_start(&server, ADMIN_KEY)) {
        test_public_creation();
        test_management();
        test_notes();
        test_reports();
        test_threats();
        test_private_stats();
        test_images();
        test_pages();
        test_misc_api();
        test_romanian_pages();
        test_reported_public_links();
    }
    test_server_stop(&server);
    if (failures != 0) return 1;
    puts("test_features: ok");
    return 0;
}
