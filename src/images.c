#include "images.h"
#include "db.h"
#include "http.h"
#include "png.h"
#include "qr.h"
#include "strbuf.h"
#include "utils.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_QR_TEXT 600U
#define SVG_TYPE "image/svg+xml; charset=utf-8"

static const uint8_t k_green[3] = { 15, 61, 46 };
static const uint8_t k_white[3] = { 255, 255, 255 };
static const uint8_t k_ink[3] = { 16, 35, 29 };
static const uint8_t k_muted[3] = { 90, 112, 103 };
static const uint8_t k_coral[3] = { 214, 69, 38 };

struct qr_request {
    struct qr_style style;
    enum qr_ecc ecc;
    int size;
    int is_png;
    char fg[8];
    char bg[8];
};

// Looks up one option by name, from the query string or from a JSON body.
typedef const char *(*option_lookup)(void *source, const char *name);

static const char *query_option(void *source, const char *name) {
    return MHD_lookup_connection_value(source, MHD_GET_ARGUMENT_KIND, name);
}

static const char *json_option(void *source, const char *name) {
    return cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(source, name));
}

static int parse_int(const char *text, int min_val, int max_val, int fallback) {
    if (!text || !text[0] || strlen(text) > 5U || strspn(text, "0123456789") != strlen(text)) return fallback;
    int value = (int)strtol(text, NULL, 10);
    return value < min_val || value > max_val ? fallback : value;
}

static void copy_color(char out[8], const char *value, const char *fallback) {
    if (value && value[0] == '#') value++;
    int valid = value && strlen(value) == 6U && strspn(value, "0123456789abcdefABCDEF") == 6U;
    if (valid) snprintf(out, 8U, "#%.6s", value);
    else snprintf(out, 8U, "%s", fallback);
}

static void parse_qr_request(struct qr_request *req, option_lookup lookup, void *source) {
    static const struct { const char *name; const char *fg; const char *bg; } themes[] = {
        { "dark", "#e2e8f0", "#0f172a" }, { "cyber", "#38bdf8", "#0b1120" },
        { "emerald", "#064e3b", "#ecfdf5" }, { "sunset", "#7c2d12", "#fff7ed" }
    };
    const char *fg = "#0f172a";
    const char *bg = "#ffffff";
    const char *theme = lookup(source, "theme");
    for (size_t i = 0; theme && i < sizeof(themes) / sizeof(themes[0]); i++) {
        if (strcmp(theme, themes[i].name) == 0) {
            fg = themes[i].fg;
            bg = themes[i].bg;
        }
    }
    memset(req, 0, sizeof(*req));
    copy_color(req->fg, lookup(source, "fg"), fg);
    copy_color(req->bg, lookup(source, "bg"), bg);

    const char *ecc = lookup(source, "ecc");
    req->ecc = QR_ECC_M;
    if (ecc && strcmp(ecc, "L") == 0) req->ecc = QR_ECC_L;
    else if (ecc && strcmp(ecc, "Q") == 0) req->ecc = QR_ECC_Q;
    else if (ecc && strcmp(ecc, "H") == 0) req->ecc = QR_ECC_H;

    const char *shape = lookup(source, "shape");
    if (shape && strcmp(shape, "dots") == 0) req->style.shape = QR_SHAPE_DOTS;
    else if (shape && strcmp(shape, "rounded") == 0) req->style.shape = QR_SHAPE_ROUNDED;
    req->style.border = parse_int(lookup(source, "border"), 1, 12, 4);
    req->size = parse_int(lookup(source, "size"), 64, 1600, 1024);
    req->style.fg = req->fg;
    req->style.bg = req->bg;
}

static int send_image(struct MHD_Connection *connection, void *data, size_t len,
                      const char *type, const char *cache, const char *disposition) {
    if (!data) return send_error(connection, MHD_HTTP_INTERNAL_SERVER_ERROR, "Could not draw the image");
    struct http_reply reply = {
        .data = data, .len = len, .owned = data, .content_type = type,
        .cache_control = cache, .disposition = disposition, .cross_origin = 1
    };
    return http_send(connection, MHD_HTTP_OK, &reply);
}

static int send_qr(struct MHD_Connection *connection, const char *text, const struct qr_request *req,
                   const char *cache, const char *disposition) {
    struct qr_code qr;
    if (qr_encode(text, req->ecc, &qr) != 0) {
        return send_error(connection, MHD_HTTP_BAD_REQUEST, "The text is empty or too long for a QR code");
    }
    if (req->is_png) {
        size_t len = 0;
        unsigned char *png = qr_render_png(&qr, &req->style, req->size, &len);
        return send_image(connection, png, len, "image/png", cache, disposition);
    }
    char *svg = qr_render_svg(&qr, &req->style);
    return send_image(connection, svg, svg ? strlen(svg) : 0, SVG_TYPE, cache, disposition);
}

int image_custom_qr(struct MHD_Connection *connection, const char *client_ip, const cJSON *json) {
    if (scoped_rate_limit("qr", client_ip, STATS_RATE_LIMIT * 2) != 0) {
        return send_error(connection, MHD_HTTP_TOO_MANY_REQUESTS, "Rate limit exceeded");
    }
    const char *text = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(json, "text"));
    if (!text || !text[0] || strlen(text) > MAX_QR_TEXT) {
        return send_error(connection, MHD_HTTP_BAD_REQUEST, "text must be between 1 and 600 bytes");
    }
    struct qr_request req;
    parse_qr_request(&req, json_option, (void *)(uintptr_t)json);
    const char *format = json_option((void *)(uintptr_t)json, "format");
    req.is_png = format && strcmp(format, "png") == 0;
    return send_qr(connection, text, &req, NULL, NULL);
}

// Splits "<slug>.svg" or "<slug>.png". A missing extension means SVG.
static int parse_image_name(const char *name, char slug[MAX_SLUG_LEN], int *is_png) {
    const char *dot = strrchr(name, '.');
    size_t len = dot ? (size_t)(dot - name) : strlen(name);
    if (dot && strcmp(dot, ".svg") != 0 && strcmp(dot, ".png") != 0) return -1;
    if (len == 0 || len >= MAX_SLUG_LEN) return -1;
    memcpy(slug, name, len);
    slug[len] = '\0';
    *is_png = dot && dot[1] == 'p';
    return is_valid_slug(slug, MAX_SLUG_LENGTH) ? 0 : -1;
}

static int draw_wrapped(const struct png_image *image, int x, int y, int height, int width, int max_lines,
                        const char *text, const uint8_t color[3]) {
    for (int line = 0; line < max_lines && *text; line++) {
        char buf[512];
        size_t len = strlen(text);
        size_t fit = len;
        // Move words to the next line until this one fits; the last line is cut instead.
        while (line + 1 < max_lines && fit > 0) {
            snprintf(buf, sizeof(buf), "%.*s", (int)fit, text);
            if (png_text_width(buf, height) <= width) break;
            size_t cut = fit - 1U;
            while (cut > 0 && text[cut] != ' ') cut--;
            fit = cut;
        }
        if (fit == 0) {
            fit = len;
            line = max_lines;
        }
        snprintf(buf, sizeof(buf), "%.*s", (int)fit, text);
        png_draw_text(image, x, y, height, width, buf, color);
        text += fit;
        while (*text == ' ') text++;
        y += height + height / 12;
    }
    return y;
}

static unsigned char *draw_card(const char *kicker, const char *title, const char *detail,
                                const char *footer, const char *qr_text, size_t *len_out) {
    struct png_image image;
    if (png_image_init(&image, 1200, 630, k_green) != 0) return NULL;
    png_fill_rect(&image, 60, 80, 1080, 470, k_white);
    for (int y = 80; y <= 550; y += 235) png_fill_circle(&image, 780, y, y == 315 ? 0 : 26, k_green);
    for (int y = 124; y < 520; y += 24) png_fill_rect(&image, 778, y, 4, 12, k_green);

    png_draw_text(&image, 108, 118, 40, 620, kicker, k_muted);
    int y = draw_wrapped(&image, 108, 180, 76, 630, 2, title, k_ink);
    png_draw_text(&image, 108, y + 10, 44, 630, detail, k_muted);
    png_draw_text(&image, 108, 466, 48, 630, footer, k_coral);

    struct qr_code qr;
    if (qr_encode(qr_text, QR_ECC_M, &qr) == 0) {
        int scale = 280 / qr.size;
        int side = qr.size * scale;
        int left = 780 + (360 - side) / 2;
        int top = 80 + (470 - side) / 2;
        for (int row = 0; row < qr.size; row++) {
            for (int col = 0; col < qr.size; col++) {
                if (qr.modules[row][col]) png_fill_rect(&image, left + col * scale, top + row * scale, scale, scale, k_green);
            }
        }
    }
    unsigned char *png = png_encode(&image, len_out);
    png_image_free(&image);
    return png;
}

static const char *display_host(void) {
    const char *scheme = strstr(g_base_url, "://");
    return scheme ? scheme + 3 : g_base_url;
}

static int handle_link_card(struct MHD_Connection *connection, const char *slug) {
    char *text = get_link_inspect_json(slug);
    cJSON *info = text ? cJSON_Parse(text) : NULL;
    free(text);
    if (!info) return send_error(connection, MHD_HTTP_NOT_FOUND, "Link not found");
    const char *title = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(info, "title"));
    const char *domain = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(info, "target_domain"));
    int locked = cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(info, "has_password"));

    char short_url[MAX_FULL_URL_LEN];
    char label[MAX_FULL_URL_LEN];
    char detail[320];
    snprintf(short_url, sizeof(short_url), "%s/%s", g_base_url, slug);
    snprintf(label, sizeof(label), "%s/%s", display_host(), slug);
    if (locked) snprintf(detail, sizeof(detail), "Password required");
    else if (domain) snprintf(detail, sizeof(detail), "Goes to %s", domain);
    else snprintf(detail, sizeof(detail), "This link is not active");
    size_t len = 0;
    unsigned char *png = draw_card("Short link", title && title[0] ? title : slug, detail, label, short_url, &len);
    cJSON_Delete(info);
    return send_image(connection, png, len, "image/png", "public, max-age=600", NULL);
}

static int handle_badge(struct MHD_Connection *connection, const char *slug) {
    int total = 0;
    int unique = 0;
    char ignored[MAX_URL_BUFFER];
    int requires_password = 0;
    int state = get_link(slug, ignored, sizeof(ignored), &requires_password);
    int is_private = (link_flags(slug) & LINK_STATS_PRIVATE) != 0;
    (void)get_stats(slug, &total, &unique);

    const char *metric = query_option(connection, "metric");
    char value[48];
    if ((metric && strcmp(metric, "status") == 0) || is_private) snprintf(value, sizeof(value), "%s", state == 0 ? "active" : "inactive");
    else if (metric && strcmp(metric, "unique") == 0) snprintf(value, sizeof(value), "%d unique", unique);
    else snprintf(value, sizeof(value), "%d visits", total);

    static const struct { const char *name; const char *color; } colors[] = {
        { "emerald", "#047857" }, { "amber", "#b45309" }, { "rose", "#be123c" }, { "violet", "#6d28d9" }
    };
    const char *accent = "#0f3d2e";
    const char *color = query_option(connection, "color");
    for (size_t i = 0; color && i < sizeof(colors) / sizeof(colors[0]); i++) {
        if (strcmp(color, colors[i].name) == 0) accent = colors[i].color;
    }

    const char *label_param = query_option(connection, "label");
    char label[41];
    snprintf(label, sizeof(label), "%s", label_param && label_param[0] && strlen(label_param) <= 40U &&
             is_valid_text(label_param) ? label_param : slug);
    int left = (int)strlen(label) * 7 + 18;
    int right = (int)strlen(value) * 7 + 18;

    struct strbuf svg = {0};
    strbuf_printf(&svg, "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"%d\" height=\"20\" role=\"img\" aria-label=\"", left + right);
    strbuf_html(&svg, label);
    strbuf_printf(&svg, ": %s\"><rect width=\"%d\" height=\"20\" rx=\"3\" fill=\"#10231d\"/>"
                        "<path fill=\"%s\" d=\"M%d 0h%da3 3 0 0 1 3 3v14a3 3 0 0 1-3 3h-%dz\"/>"
                        "<g fill=\"#fff\" text-anchor=\"middle\" font-family=\"ui-monospace,Menlo,Consolas,monospace\" font-size=\"11\">"
                        "<text x=\"%d\" y=\"14\">", value, left + right, accent, left, right - 3, right - 3, left / 2);
    strbuf_html(&svg, label);
    strbuf_printf(&svg, "</text><text x=\"%d\" y=\"14\" font-weight=\"bold\">%s</text></g></svg>", left + right / 2, value);
    char *out = strbuf_take(&svg);
    return send_image(connection, out, out ? strlen(out) : 0, SVG_TYPE, "public, max-age=300", NULL);
}

// The app mark: a white ticket with a coral stub on green.
static int handle_icon(struct MHD_Connection *connection, int size) {
    struct png_image image;
    if (png_image_init(&image, size, size, k_green) != 0) return send_error(connection, MHD_HTTP_INTERNAL_SERVER_ERROR, "Memory error");
    int unit = size / 32;
    int offset = (size - 32 * unit) / 2;
    int cut = offset + 20 * unit;
    png_fill_rect(&image, offset + 5 * unit, offset + 9 * unit, 14 * unit, 14 * unit, k_white);
    png_fill_rect(&image, offset + 21 * unit, offset + 9 * unit, 6 * unit, 14 * unit, k_coral);
    png_fill_circle(&image, cut, offset + 9 * unit, 2 * unit + unit / 2, k_green);
    png_fill_circle(&image, cut, offset + 23 * unit, 2 * unit + unit / 2, k_green);
    size_t len = 0;
    unsigned char *png = png_encode(&image, &len);
    png_image_free(&image);
    return send_image(connection, png, len, "image/png", "public, max-age=604800", NULL);
}

int image_route(struct MHD_Connection *connection, const char *url, const char *client_ip, int *ret_out) {
    enum { QR, CARD, BADGE, SITE_CARD, ICON } kind;
    const char *name = NULL;
    int icon_size = 0;
    if (strncmp(url, "/qr/", 4) == 0) { kind = QR; name = url + 4; }
    else if (strncmp(url, "/og/", 4) == 0) { kind = CARD; name = url + 4; }
    else if (strncmp(url, "/badge/", 7) == 0) { kind = BADGE; name = url + 7; }
    else if (strcmp(url, "/og.png") == 0 || strcmp(url, "/og-ro.png") == 0) kind = SITE_CARD;
    else if (strcmp(url, "/icon-192.png") == 0) { kind = ICON; icon_size = 192; }
    else if (strcmp(url, "/icon-512.png") == 0) { kind = ICON; icon_size = 512; }
    else if (strcmp(url, "/apple-touch-icon.png") == 0) { kind = ICON; icon_size = 180; }
    else return 0;

    char slug[MAX_SLUG_LEN] = {0};
    int is_png = 0;
    if (name && parse_image_name(name, slug, &is_png) != 0) {
        *ret_out = send_error(connection, MHD_HTTP_BAD_REQUEST, "Invalid slug");
        return 1;
    }
    if (scoped_rate_limit("image", client_ip, STATS_RATE_LIMIT * 2) != 0) {
        *ret_out = send_error(connection, MHD_HTTP_TOO_MANY_REQUESTS, "Rate limit exceeded");
        return 1;
    }
    if (name && link_flags(slug) < 0) {
        *ret_out = send_error(connection, MHD_HTTP_NOT_FOUND, "Link not found");
        return 1;
    }

    switch (kind) {
        case QR: {
            char short_url[MAX_FULL_URL_LEN];
            char disposition[96];
            struct qr_request req;
            parse_qr_request(&req, query_option, connection);
            req.is_png = is_png;
            snprintf(short_url, sizeof(short_url), "%s/%s", g_base_url, slug);
            snprintf(disposition, sizeof(disposition), "attachment; filename=\"qr-%s.%s\"", slug, is_png ? "png" : "svg");
            *ret_out = send_qr(connection, short_url, &req, "public, max-age=3600",
                               query_option(connection, "download") ? disposition : NULL);
            break;
        }
        case CARD:
            if (is_png) {
                *ret_out = handle_link_card(connection, slug);
            } else {
                // Social networks do not render SVG previews; old URLs lead to the PNG.
                char location[MAX_FULL_URL_LEN];
                snprintf(location, sizeof(location), "%s/og/%s.png", g_base_url, slug);
                *ret_out = send_redirect(connection, MHD_HTTP_PERMANENT_REDIRECT, location);
            }
            break;
        case BADGE:
            *ret_out = handle_badge(connection, slug);
            break;
        case SITE_CARD: {
            size_t len = 0;
            int is_romanian = strcmp(url, "/og-ro.png") == 0;
            unsigned char *png = is_romanian
                ? draw_card(display_host(), "Intră un link lung, iese unul scurt.", "Expirare, parole, coduri QR",
                            "Linkuri scurte și coduri QR", g_base_url, &len)
                : draw_card(display_host(), "Long link in, short link out.", "Expiry, passwords, QR codes",
                            "Short links and QR codes", g_base_url, &len);
            *ret_out = send_image(connection, png, len, "image/png", "public, max-age=86400", NULL);
            break;
        }
        case ICON:
            *ret_out = handle_icon(connection, icon_size);
            break;
    }
    return 1;
}
