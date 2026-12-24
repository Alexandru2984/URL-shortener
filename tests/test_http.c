#include "http_test.h"

int main(void) {
    struct test_server server;
    const uint16_t port = 18981;
    const char *admin_key = "test-admin-master-key-0123456789abcdef";
    struct MHD_Daemon *daemon = test_server_start(&server, port, admin_key);

    if (daemon) {
        static char resp[65536];

        // 1. Health & strict CSP headers (no 'unsafe-inline')
        CHECK(send_http_request(port, "GET", "/health", NULL, NULL, resp, sizeof(resp)) == 200);
        CHECK(strstr(resp, "\"status\":\"ok\"") != NULL);
        CHECK(strstr(resp, "script-src 'self'; style-src 'self'") != NULL);
        CHECK(strstr(resp, "unsafe-inline") == NULL);
        CHECK(send_http_request(port, "HEAD", "/health", NULL, NULL, resp, sizeof(resp)) == 200);

        // 2. Static assets, OpenAPI 3.0 & SEO routes
        CHECK(send_http_request(port, "GET", "/assets/css/site.css", NULL, NULL, resp, sizeof(resp)) == 200);
        CHECK(send_http_request(port, "GET", "/assets/js/home.js", NULL, NULL, resp, sizeof(resp)) == 200);
        CHECK(send_http_request(port, "GET", "/favicon.svg", NULL, NULL, resp, sizeof(resp)) == 200);
        CHECK(send_http_request(port, "GET", "/openapi.json", NULL, NULL, resp, sizeof(resp)) == 200);
        CHECK(strstr(resp, "\"openapi\": \"3.0.3\"") != NULL);
        CHECK(send_http_request(port, "GET", "/docs", NULL, NULL, resp, sizeof(resp)) == 200);
        CHECK(strstr(resp, "<form id=\"console\"") != NULL);
        CHECK(send_http_request(port, "GET", "/assets/js/docs.js", NULL, NULL, resp, sizeof(resp)) == 200);
        CHECK(send_http_request(port, "GET", "/sitemap.xml", NULL, NULL, resp, sizeof(resp)) == 200);
        CHECK(strstr(resp, "<loc>https://c.micutu.com/</loc>") != NULL);
        CHECK(send_http_request(port, "GET", "/robots.txt", NULL, NULL, resp, sizeof(resp)) == 200);
        CHECK(strstr(resp, "Sitemap: https://c.micutu.com/sitemap.xml") != NULL);

        // 3. Unauthorized & SSRF rejection
        CHECK(send_http_request(port, "POST", "/shorten", NULL,
                                "{\"url\":\"https://example.test/ok\"}", resp, sizeof(resp)) == 401);
        CHECK(send_http_request(port, "POST", "/shorten", admin_key,
                                "{\"url\":\"http://127.0.0.1:8086/admin\"}", resp, sizeof(resp)) == 400);
        CHECK(send_http_request(port, "POST", "/shorten", admin_key,
                                "{\"url\":\"https://c.micutu.com/self-loop\"}", resp, sizeof(resp)) == 400);

        // 4. Create Scoped Creator Token and test least-privilege isolation
        CHECK(send_http_request(port, "POST", "/api/admin/tokens", admin_key,
                                "{\"name\":\"CI Bot\",\"ttl_days\":7}", resp, sizeof(resp)) == 201);
        cJSON *tok_json = cJSON_Parse(find_http_body(resp));
        CHECK(tok_json != NULL);
        char creator_token[64] = {0};
        if (tok_json) {
            const char *t = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(tok_json, "token"));
            if (t) snprintf(creator_token, sizeof(creator_token), "%s", t);
            cJSON_Delete(tok_json);
        }
        CHECK(strncmp(creator_token, "csh_", 4U) == 0);

        // Creator token CANNOT access admin endpoints
        CHECK(send_http_request(port, "GET", "/api/admin/links", creator_token, NULL, resp, sizeof(resp)) == 401);

        // Creator token CAN create short links
        CHECK(send_http_request(
                  port, "POST", "/shorten", creator_token,
                  "{\"url\":\"https://example.test/landing\",\"custom_slug\":\"e2e-slug\",\"max_clicks\":1,\"title\":\"E2E\",\"tags\":\"ci,bio-e2e\"}",
                  resp, sizeof(resp)) == 201);

        // 5. QR SVG (including themed QR), Link Inspector, Redirect & 1-Click Burn limit
        CHECK(send_http_request(port, "GET", "/qr/e2e-slug.svg", NULL, NULL, resp, sizeof(resp)) == 200);
        CHECK(strstr(resp, "<svg xmlns=\"http://www.w3.org/2000/svg\"") != NULL);
        CHECK(send_http_request(port, "GET", "/qr/e2e-slug.svg?theme=cyber", NULL, NULL, resp, sizeof(resp)) == 200);
        CHECK(strstr(resp, "fill=\"#38bdf8\"") != NULL);
        CHECK(send_http_request(port, "GET", "/badge/e2e-slug.svg?color=emerald", NULL, NULL, resp, sizeof(resp)) == 200);
        CHECK(strstr(resp, "<svg xmlns=\"http://www.w3.org/2000/svg\"") != NULL);
        CHECK(strstr(resp, "visits") != NULL);

        CHECK(send_http_request(port, "GET", "/api/inspect/e2e-slug", NULL, NULL, resp, sizeof(resp)) == 200);
        CHECK(strstr(resp, "https://example.test/landing") != NULL);
        CHECK(send_http_request(port, "GET", "/e2e-slug+", NULL, NULL, resp, sizeof(resp)) == 200);

        // Regression: HEAD must neither burn a one-click link nor reveal its destination
        CHECK(send_http_request(port, "HEAD", "/e2e-slug", NULL, NULL, resp, sizeof(resp)) == 200);
        CHECK(strstr(resp, "Location:") == NULL);
        CHECK(send_http_request(port, "GET", "/e2e-slug", NULL, NULL, resp, sizeof(resp)) == 302);
        CHECK(strstr(resp, "Location: https://example.test/landing") != NULL);

        // Second click on max_clicks=1 link must return 410 Gone
        CHECK(send_http_request(port, "GET", "/e2e-slug", NULL, NULL, resp, sizeof(resp)) == 410);

        // 6. Admin edit link to increase max_clicks and re-test redirect
        CHECK(send_http_request(
                  port, "PUT", "/api/admin/links/e2e-slug", admin_key,
                  "{\"url\":\"https://example.test/landing-v2\",\"max_clicks\":5,\"ttl_hours\":-1,\"is_active\":true,\"tags\":\"ci,bio-e2e\"}",
                  resp, sizeof(resp)) == 200);
        CHECK(send_http_request(port, "GET", "/e2e-slug", NULL, NULL, resp, sizeof(resp)) == 302);
        CHECK(strstr(resp, "Location: https://example.test/landing-v2") != NULL);

        // 7. Stats, CSV Export, Audit Log, and Delete
        CHECK(send_http_request(port, "GET", "/api/stats/e2e-slug", NULL, NULL, resp, sizeof(resp)) == 200);
        CHECK(strstr(resp, "\"total_visits\":2") != NULL);
        CHECK(send_http_request(port, "GET", "/api/admin/export.csv", admin_key, NULL, resp, sizeof(resp)) == 200);
        CHECK(strstr(resp, "\"e2e-slug\"") != NULL);
        CHECK(send_http_request(port, "GET", "/api/admin/audit", admin_key, NULL, resp, sizeof(resp)) == 200);
        CHECK(strstr(resp, "link.create") != NULL);

        // 8. Social Preview Card (/p/<slug>), Link-in-Bio Hub (/bio/<tag>), Bulk Shorten, Metrics & System Diagnostics
        CHECK(send_http_request(port, "GET", "/p/e2e-slug", NULL, NULL, resp, sizeof(resp)) == 200);
        CHECK(strstr(resp, "property=\"og:title\"") != NULL);
        CHECK(send_http_request(port, "GET", "/bio/e2e", NULL, NULL, resp, sizeof(resp)) == 200);
        CHECK(strstr(resp, "/e2e-slug") != NULL);
        CHECK(send_http_request(port, "GET", "/api/bio/e2e", NULL, NULL, resp, sizeof(resp)) == 200);
        CHECK(strstr(resp, "\"profile\":\"e2e\"") != NULL);

        CHECK(send_http_request(
                  port, "POST", "/api/bulk/shorten", creator_token,
                  "{\"links\":[{\"url\":\"https://example.test/b1\",\"custom_slug\":\"bulk-1\",\"tags\":\"batch\"},{\"url\":\"https://example.test/b2\",\"custom_slug\":\"bulk-2\",\"tags\":\"batch\"}]}",
                  resp, sizeof(resp)) == 201);
        CHECK(strstr(resp, "\"created\":2") != NULL);

        CHECK(send_http_request(port, "GET", "/metrics", NULL, NULL, resp, sizeof(resp)) == 401);
        CHECK(send_http_request(port, "GET", "/metrics", admin_key, NULL, resp, sizeof(resp)) == 200);
        CHECK(strstr(resp, "shortener_links_total") != NULL);
        CHECK(send_http_request(port, "GET", "/api/admin/system", admin_key, NULL, resp, sizeof(resp)) == 200);
        CHECK(strstr(resp, "\"sqlite_version\"") != NULL);
        CHECK(send_http_request(port, "GET", "/api/admin/backup.json", admin_key, NULL, resp, sizeof(resp)) == 200);
        CHECK(strstr(resp, "\"c.micutu.com-snapshot-v2\"") != NULL);
        CHECK(send_http_request(
                  port, "POST", "/api/admin/restore", admin_key,
                  "{\"links\":[{\"slug\":\"restored-e2e\",\"url\":\"https://example.test/restored\"}]}",
                  resp, sizeof(resp)) == 200);
        CHECK(strstr(resp, "\"restored\":1") != NULL);
        CHECK(send_http_request(port, "GET", "/restored-e2e", NULL, NULL, resp, sizeof(resp)) == 302);
        CHECK(send_http_request(
                  port, "POST", "/api/admin/bulk-action", admin_key,
                  "{\"action\":\"disable\",\"slugs\":[\"bulk-1\",\"bulk-2\"]}",
                  resp, sizeof(resp)) == 200);
        CHECK(strstr(resp, "\"affected\":2") != NULL);
        CHECK(send_http_request(port, "GET", "/bulk-1", NULL, NULL, resp, sizeof(resp)) == 410);
        CHECK(send_http_request(port, "POST", "/api/admin/maintenance", admin_key, "{}", resp, sizeof(resp)) == 200);
        CHECK(strstr(resp, "\"wal_checkpointed\"") != NULL);

        // 9. Interstitial safety preview mode & per-link analytics CSV export
        CHECK(send_http_request(
                  port, "POST", "/shorten", admin_key,
                  "{\"url\":\"https://example.test/safe-preview\",\"custom_slug\":\"preview-me\",\"interstitial\":true}",
                  resp, sizeof(resp)) == 201);
        CHECK(send_http_request(port, "GET", "/preview-me", NULL, NULL, resp, sizeof(resp)) == 200);
        CHECK(strstr(resp, "Location:") == NULL);
        CHECK(send_http_request(port, "GET", "/preview-me?direct=1", NULL, NULL, resp, sizeof(resp)) == 302);
        CHECK(strstr(resp, "Location: https://example.test/safe-preview") != NULL);
        CHECK(send_http_request(port, "GET", "/api/inspect/preview-me", NULL, NULL, resp, sizeof(resp)) == 200);
        CHECK(strstr(resp, "\"interstitial\":true") != NULL);
        CHECK(send_http_request(port, "GET", "/api/stats/preview-me/export.csv", NULL, NULL, resp, sizeof(resp)) == 200);
        CHECK(strstr(resp, "text/csv") != NULL);
        CHECK(strstr(resp, "category,dimension,visits,unique_visitors") != NULL);
        CHECK(send_http_request(port, "GET", "/api/stats/missing-xyz/export.csv", NULL, NULL, resp, sizeof(resp)) == 404);

        // 10. Query parameter passthrough / forwarding
        CHECK(send_http_request(port, "GET", "/restored-e2e?utm_source=twitter&promo=50", NULL, NULL, resp, sizeof(resp)) == 302);
        CHECK(strstr(resp, "Location: https://example.test/restored?utm_source=twitter&promo=50") != NULL);

        // Regression: forwarded values are encoded again and cannot add parameters
        CHECK(send_http_request(port, "GET", "/restored-e2e?q=a%26role%3Dadmin&s=hello%20world", NULL, NULL, resp, sizeof(resp)) == 302);
        CHECK(strstr(resp, "Location: https://example.test/restored?q=a%26role%3Dadmin&s=hello%20world") != NULL);

        // Bulk reports every failure in place, and PUT keeps the fields it does not mention
        CHECK(send_http_request(port, "POST", "/api/bulk/shorten", creator_token,
                                "{\"links\":[{\"url\":\"ftp://nope\"},{\"url\":\"https://example.test/b3\",\"mobile_url\":\"https://m.example.test/\",\"custom_slug\":\"bulk-3\"}]}",
                                resp, sizeof(resp)) == 201);
        CHECK(strstr(resp, "\"failed\":1") != NULL && strstr(resp, "\"error\":") != NULL);
        CHECK(send_http_request(port, "PUT", "/api/admin/links/bulk-3", admin_key,
                                "{\"url\":\"https://example.test/b3\",\"title\":\"\xC8\x98tiri\"}", resp, sizeof(resp)) == 200);
        CHECK(send_http_request(port, "GET", "/api/admin/links?q=bulk-3", admin_key, NULL, resp, sizeof(resp)) == 200);
        CHECK(strstr(resp, "https://m.example.test/") != NULL);
        CHECK(send_http_request(port, "GET", "/inspect/bulk-3", NULL, NULL, resp, sizeof(resp)) == 200);
        CHECK(strstr(resp, "\xC8\x98tiri") != NULL);

        // 11. Domain Blacklist: Admin API, Rejection on Creation, and Live Redirect Blocking
        CHECK(send_http_request(port, "POST", "/api/admin/blacklist", admin_key,
                                "{\"pattern\":\"malware-e2e.test\",\"reason\":\"Malware site\"}",
                                resp, sizeof(resp)) == 201);
        CHECK(send_http_request(port, "GET", "/api/admin/blacklist", admin_key, NULL, resp, sizeof(resp)) == 200);
        CHECK(strstr(resp, "malware-e2e.test") != NULL);

        // Shorten to blacklisted domain must fail
        CHECK(send_http_request(port, "POST", "/shorten", admin_key,
                                "{\"url\":\"https://malware-e2e.test/exploit\"}", resp, sizeof(resp)) == 400);

        CHECK(send_http_request(port, "POST", "/shorten", admin_key,
                                "{\"url\":\"HTTPS://Malware-E2E.test/exploit\"}", resp, sizeof(resp)) == 400);
        CHECK(send_http_request(port, "PUT", "/api/admin/links/preview-me", admin_key,
                                "{\"url\":\"HTTPS://malware-e2e.test/swap\"}", resp, sizeof(resp)) == 400);

        // Unblock domain
        CHECK(send_http_request(port, "DELETE", "/api/admin/blacklist/malware-e2e.test", admin_key, NULL, resp, sizeof(resp)) == 200);

        // Shorten now succeeds
        CHECK(send_http_request(port, "POST", "/shorten", admin_key,
                                "{\"url\":\"https://malware-e2e.test/exploit\",\"custom_slug\":\"unblocked-slug\"}",
                                resp, sizeof(resp)) == 201);

        // Re-block domain to verify redirect time blocking
        CHECK(send_http_request(port, "POST", "/api/admin/blacklist", admin_key,
                                "{\"pattern\":\"malware-e2e.test\",\"reason\":\"Flagged after link creation\"}",
                                resp, sizeof(resp)) == 201);
        CHECK(send_http_request(port, "GET", "/unblocked-slug", NULL, NULL, resp, sizeof(resp)) == 403);

        // 12. Social crawler OpenGraph preview (e.g. Telegram / Twitter bot does not redirect, serves rich card)
        CHECK(send_http_request_ex(port, "GET", "/preview-me", NULL,
                                   "Mozilla/5.0 (compatible; TelegramBot; +https://telegram.org/bot)", NULL,
                                   resp, sizeof(resp)) == 200);
        CHECK(strstr(resp, "property=\"og:title\"") != NULL);
        CHECK(strstr(resp, "property=\"og:image\" content=\"https://c.micutu.com/og/preview-me.png\"") != NULL);

        // 13. Social card as PNG (networks do not render SVG; old .svg addresses redirect), Bio vCard (.vcf), Public Platform Pulse & Time-Window Routing
        CHECK(send_http_request(port, "GET", "/og/preview-me.svg", NULL, NULL, resp, sizeof(resp)) == 308);
        CHECK(strstr(resp, "Location: https://c.micutu.com/og/preview-me.png") != NULL);
        CHECK(send_http_request(port, "GET", "/og/preview-me.png", NULL, NULL, resp, sizeof(resp)) == 200);
        CHECK(strstr(resp, "Content-Type: image/png") != NULL);
        const unsigned char *png = (const unsigned char *)find_http_body(resp);
        CHECK(memcmp(png, "\x89PNG\r\n\x1a\n", 8U) == 0);
        CHECK(png[18] == 0x04 && png[19] == 0xb0 && png[22] == 0x02 && png[23] == 0x76); // 1200x630
        CHECK(send_http_request(port, "GET", "/bio/e2e.vcf", NULL, NULL, resp, sizeof(resp)) == 200);
        CHECK(strstr(resp, "BEGIN:VCARD") != NULL);
        CHECK(send_http_request(port, "GET", "/api/trends", NULL, NULL, resp, sizeof(resp)) == 200);
        CHECK(strstr(resp, "\"active_public_links\"") != NULL);
        CHECK(send_http_request(
                  port, "POST", "/shorten", admin_key,
                  "{\"url\":\"https://example.test/off-hours\",\"custom_slug\":\"daypart-e2e\",\"time_start_hour\":9,\"time_end_hour\":17,\"time_url\":\"https://example.test/work-hours\"}",
                  resp, sizeof(resp)) == 201);
        CHECK(send_http_request(port, "GET", "/api/inspect/daypart-e2e", NULL, NULL, resp, sizeof(resp)) == 200);
        CHECK(strstr(resp, "\"has_time_route\":true") != NULL);
        CHECK(strstr(resp, "\"time_start_hour\":9") != NULL);

        CHECK(send_http_request(port, "DELETE", "/e2e-slug", admin_key, NULL, resp, sizeof(resp)) == 200);
        CHECK(send_http_request(port, "GET", "/e2e-slug", NULL, NULL, resp, sizeof(resp)) == 404);

    }

    test_server_stop(&server);
    if (failures != 0) return 1;
    puts("test_http: ok");
    return 0;
}
