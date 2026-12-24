// libFuzzer entry point for everything that parses untrusted bytes: `make fuzz`.
// The first byte picks the target, so one corpus covers all of them.
#include "db.h"
#include "extras.h"
#include "png.h"
#include "pow.h"
#include "qr.h"
#include "utils.h"
#include <assert.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define BASE_URL "https://c.example.org"

int LLVMFuzzerInitialize(int *argc, char ***argv);
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerInitialize(int *argc, char ***argv) {
    (void)argc;
    (void)argv;
    if (init_db(":memory:", "fuzz-analytics-key") != 0 || extras_init() != 0) abort();
    return 0;
}

static void fuzz_url(const char *text) {
    char host[256];
    char out[4096];
    if (is_safe_redirect_url(text, BASE_URL, 2048U)) {
        // A destination that is accepted must have a host the blocklist can check.
        assert(is_valid_http_url(text, 2048U));
        assert(extract_url_hostname(text, host, sizeof(host)) && host[0]);
        assert(strpbrk(host, "/\\@?# ") == NULL);
    }
    (void)extract_url_hostname(text, host, 8U);
    if (append_utm_params(text, "mail", "a b", text, out, sizeof(out)) == 0) assert(strlen(out) < sizeof(out));
    if (merge_query_string_into_url(text, "a=1&b=2", out, sizeof(out)) == 0) assert(strlen(out) < sizeof(out));
    (void)merge_query_string_into_url("https://example.org/p?x=1#f", text, out, 64U);
    (void)is_domain_blacklisted(text);
}

static void fuzz_text(const char *text) {
    char out[128];
    char small[3];
    slugify(text, out, 31);
    assert(out[0] == '\0' || is_valid_slug(out, 31U));
    html_escape(text, out, sizeof(out));
    assert(strpbrk(out, "<>\"'") == NULL);
    html_escape(text, small, sizeof(small));
    sanitize_csv_field(text, out, sizeof(out));
    sanitize_country_code(text, small, sizeof(small));
    classify_user_agent(text, out, sizeof(out));
    classify_referrer(text, BASE_URL, out, sizeof(out));
    (void)is_valid_text(text);
    (void)is_valid_tag_list(text, 128U);
    (void)is_valid_idempotency_key(text, 64U);
    (void)is_social_crawler(text);
    (void)match_domain_pattern(text, "*.example.org");
    (void)match_domain_pattern("a.example.org", text);
    (void)pow_verify(text, "1");
    (void)pow_verify("1.2.3", text);
    (void)verify_password("x", text);
}

static void fuzz_images(const uint8_t *data, size_t size, const char *text) {
    static struct qr_code qr;
    struct qr_style style = {
        .border = size > 1U ? data[1] % 13 : 4, .fg = text, .bg = "#ffffff",
        .shape = (enum qr_shape)(size > 2U ? data[2] % 3 : 0),
    };
    if (qr_encode(text, (enum qr_ecc)(size > 3U ? data[3] % 4 : 0), &qr) == 0) {
        assert(qr.size >= 21 && qr.size <= QR_MAX_SIZE && (qr.size - 17) % 4 == 0);
        free(qr_render_svg(&qr, &style));
        size_t len = 0;
        free(qr_render_png(&qr, &style, 64, &len));
    }
    static const uint8_t white[3] = {255, 255, 255};
    static const uint8_t black[3] = {0, 0, 0};
    struct png_image image;
    if (png_image_init(&image, 80, 24, white) == 0) {
        (void)png_draw_text(&image, 2, 2, 18, 70, text, black);
        (void)png_text_width(text, 18);
        png_image_free(&image);
    }
}

static void fuzz_snapshot(const char *text) {
    cJSON *root = cJSON_Parse(text);
    if (!root) return;
    int restored = 0;
    int skipped = 0;
    (void)import_links_backup_json(root, BASE_URL, &restored, &skipped);
    cJSON_Delete(root);
    if (restored > 0) {
        free(export_links_backup_json());
        free(query_admin_links_json(text, NULL, NULL, 10, 0));
        sqlite3_exec(db, "DELETE FROM links;", NULL, NULL, NULL);
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 2U) return 0;
    char *text = malloc(size);
    if (!text) return 0;
    memcpy(text, data + 1, size - 1U);
    text[size - 1U] = '\0';
    switch (data[0] % 4) {
        case 0: fuzz_url(text); break;
        case 1: fuzz_text(text); break;
        case 2: fuzz_images(data, size, text); break;
        default: fuzz_snapshot(text); break;
    }
    free(text);
    return 0;
}
