#include "pages.h"
#include "db.h"
#include "http.h"
#include "strbuf.h"
#include "threats.h"
#include "utils.h"
#include "web.h"
#include <cjson/cJSON.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_PAGE_VARS 24
#define NO_INDEX "noindex, nofollow"

struct page {
    const char *file;
    const char *path;         // canonical path
    const char *title;
    const char *description;
    const char *robots;       // NULL = indexable
    const char *image;        // social image path, NULL = site card
};

static int send_page(struct MHD_Connection *connection, unsigned int status, const struct page *page,
                     const struct web_var *extra, size_t extra_count) {
    char canonical[MAX_FULL_URL_LEN];
    char image[MAX_FULL_URL_LEN];
    snprintf(canonical, sizeof(canonical), "%s%s", g_base_url, page->path);
    snprintf(image, sizeof(image), "%s%s", g_base_url, page->image ? page->image : "/og.png");
    const char *scheme = strstr(g_base_url, "://");

    struct web_var vars[MAX_PAGE_VARS] = {
        { "title", page->title }, { "description", page->description },
        { "canonical", canonical }, { "image", image }, { "base", g_base_url },
        { "host", scheme ? scheme + 3 : g_base_url },
        { "robots", page->robots ? page->robots : "index, follow" },
        { "public", g_public_shorten ? "1" : "0" }
    };
    size_t count = 8;
    for (size_t i = 0; i < extra_count && count < MAX_PAGE_VARS; i++) vars[count++] = extra[i];

    char *html = web_render(page->file, vars, count);
    if (!html) return send_error(connection, MHD_HTTP_INTERNAL_SERVER_ERROR, "Could not render the page");
    struct http_reply reply = {
        .data = html, .len = strlen(html), .owned = html, .content_type = "text/html; charset=utf-8",
        .cache_control = page->robots ? NULL : "no-cache",
        .retry_after = status == MHD_HTTP_TOO_MANY_REQUESTS ? "60" : NULL
    };
    return http_send(connection, status, &reply);
}

int page_error(struct MHD_Connection *connection, unsigned int status, const char *title, const char *text) {
    char code[8];
    snprintf(code, sizeof(code), "%u", status);
    const struct page page = { .file = "error.html", .path = "/", .title = title, .description = text, .robots = NO_INDEX };
    const struct web_var vars[] = { { "code", code }, { "text", text } };
    return send_page(connection, status, &page, vars, 2);
}

static int too_many_requests(struct MHD_Connection *connection) {
    return page_error(connection, MHD_HTTP_TOO_MANY_REQUESTS, "Slow down a little", "Too many requests from your network. Wait a minute and reload.");
}

int page_password(struct MHD_Connection *connection, const char *slug) {
    const struct page page = {
        .file = "password.html", .path = "/", .title = "Password required",
        .description = "This short link is protected with a password.", .robots = NO_INDEX
    };
    const struct web_var vars[] = { { "slug", slug } };
    return send_page(connection, MHD_HTTP_OK, &page, vars, 1);
}

static const char *json_text(const cJSON *json, const char *key) {
    const char *value = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(json, key));
    return value && value[0] ? value : NULL;
}

static int json_true(const cJSON *json, const char *key) {
    return cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(json, key));
}

static void add_fact(struct strbuf *out, const char *name, const char *value) {
    strbuf_puts(out, "<div><dt>");
    strbuf_html(out, name);
    strbuf_puts(out, "</dt><dd>");
    strbuf_html(out, value);
    strbuf_puts(out, "</dd></div>");
}

// Database timestamps are "YYYY-MM-DD HH:MM:SS" in UTC; the script localizes them.
static void add_date_fact(struct strbuf *out, const char *name, const char *value) {
    if (!value || strlen(value) < 19U) return;
    strbuf_puts(out, "<div><dt>");
    strbuf_html(out, name);
    strbuf_printf(out, "</dt><dd><time datetime=\"%.10sT%.8sZ\">%.16s UTC</time></dd></div>", value, value + 11, value);
}

int page_link(struct MHD_Connection *connection, const char *slug, const char *client_ip, enum link_page kind) {
    if (!is_valid_slug(slug, MAX_SLUG_LENGTH)) {
        return page_error(connection, MHD_HTTP_NOT_FOUND, "Nothing at this address", "This short link does not exist. Check it for typos.");
    }
    if (scoped_rate_limit("read", client_ip, STATS_RATE_LIMIT) != 0) return too_many_requests(connection);

    char *text = get_link_inspect_json(slug);
    cJSON *info = text ? cJSON_Parse(text) : NULL;
    free(text);
    if (!info) return page_error(connection, MHD_HTTP_NOT_FOUND, "Nothing at this address", "This short link does not exist. Check it for typos.");

    const char *status = json_text(info, "status");
    const char *title = json_text(info, "title");
    const char *target = json_text(info, "target_url");
    const char *domain = json_text(info, "target_domain");
    int is_active = status && strcmp(status, "active") == 0;
    int locked = json_true(info, "has_password");
    int routed = json_true(info, "has_mobile_route") || json_true(info, "has_ab_split") ||
                 json_true(info, "has_geo_route") || json_true(info, "has_time_route");

    static const struct { const char *status; const char *label; } labels[] = {
        { "active", "Active" }, { "expired", "Expired" }, { "disabled", "Switched off" },
        { "scheduled", "Not open yet" }, { "limit_reached", "All clicks used" }
    };
    const char *status_label = "Unknown";
    for (size_t i = 0; status && i < sizeof(labels) / sizeof(labels[0]); i++) {
        if (strcmp(status, labels[i].status) == 0) status_label = labels[i].label;
    }

    struct strbuf facts = {0};
    add_fact(&facts, "Status", status_label);
    if (locked) add_fact(&facts, "Protection", "Password required");
    if (domain) add_fact(&facts, "Encrypted connection", target && strncmp(target, "https:", 6) == 0 ? "Yes, HTTPS" : "No, plain HTTP");
    int listed = target && is_threat_url(target);
    if (target && threats_count() > 0) add_fact(&facts, "Phishing list", listed ? "This site is listed" : "Not listed");
    if (routed) add_fact(&facts, "Routing", "May open a different page depending on device, country or time");
    const cJSON *visits = cJSON_GetObjectItemCaseSensitive(info, "total_visits");
    if (cJSON_IsNumber(visits)) {
        char number[32];
        snprintf(number, sizeof(number), "%d", visits->valueint);
        add_fact(&facts, "Visits", number);
    }
    add_date_fact(&facts, "Created", json_text(info, "created_at"));
    add_date_fact(&facts, "Expires", json_text(info, "expires_at"));
    add_date_fact(&facts, "Opens", json_text(info, "activates_at"));
    char *facts_html = strbuf_take(&facts);

    char path[64];
    char image[64];
    char continue_url[64];
    char page_title[256];
    char description[320];
    snprintf(path, sizeof(path), "/p/%s", slug);
    snprintf(image, sizeof(image), "/og/%s.png", slug);
    snprintf(continue_url, sizeof(continue_url), "/%s%s", slug, locked ? "" : "?direct=1");
    if (title) snprintf(page_title, sizeof(page_title), "%.160s", title);
    else if (domain) snprintf(page_title, sizeof(page_title), "Link to %.160s", domain);
    else snprintf(page_title, sizeof(page_title), "Short link /%s", slug);
    if (!is_valid_text(page_title)) snprintf(page_title, sizeof(page_title), "Short link /%s", slug);
    if (domain) snprintf(description, sizeof(description), "This short link goes to %s.", domain);
    else snprintf(description, sizeof(description), "%s", locked ? "This short link is protected with a password." : "This short link is not active.");

    const char *lead = listed ? "Warning: reported as a phishing site" :
                       kind == LINK_PAGE_INTERSTITIAL ? "You are about to leave for" : "This short link goes to";
    const struct page page = {
        .file = "link.html", .path = path, .title = page_title, .description = description,
        .robots = NO_INDEX, .image = image
    };
    const struct web_var vars[] = {
        { "slug", slug }, { "lead", lead }, { "facts", facts_html },
        { "domain", domain ? domain : locked ? "a protected page" : "nowhere right now" },
        { "target", target ? target : locked ? "The address is shown after the password." : description },
        { "continue_url", is_active ? continue_url : "/" },
        { "continue_label", is_active ? (locked ? "Enter the password" : listed ? "Continue anyway" : "Continue") : "Go to the start page" }
    };
    int ret = send_page(connection, MHD_HTTP_OK, &page, vars, sizeof(vars) / sizeof(vars[0]));
    free(facts_html);
    cJSON_Delete(info);
    return ret;
}

int page_bio(struct MHD_Connection *connection, const char *profile, const char *client_ip) {
    char name[32];
    size_t len = strlen(profile);
    int is_card = len > 4U && strcmp(profile + len - 4U, ".vcf") == 0;
    if (is_card) len -= 4U;
    if (len >= sizeof(name)) len = 0;
    memcpy(name, profile, len);
    name[len] = '\0';
    if (!is_valid_slug(name, 24U)) return page_error(connection, MHD_HTTP_NOT_FOUND, "No page here", "This name is not valid.");
    if (scoped_rate_limit("read", client_ip, STATS_RATE_LIMIT) != 0) return too_many_requests(connection);

    if (is_card) {
        char disposition[96];
        snprintf(disposition, sizeof(disposition), "attachment; filename=\"%s.vcf\"", name);
        return send_owned(connection, MHD_HTTP_OK, get_bio_vcard(name, g_base_url), "text/vcard; charset=utf-8", disposition);
    }

    char *text = get_bio_collection_json(name);
    cJSON *root = text ? cJSON_Parse(text) : NULL;
    free(text);
    const cJSON *links = cJSON_GetObjectItemCaseSensitive(root, "links");
    if (cJSON_GetArraySize(links) == 0) {
        cJSON_Delete(root);
        return page_error(connection, MHD_HTTP_NOT_FOUND, "No page here yet", "Nobody has published links under this name.");
    }

    struct strbuf items = {0};
    const cJSON *item = NULL;
    cJSON_ArrayForEach(item, links) {
        const char *slug = json_text(item, "slug");
        const char *title = json_text(item, "title");
        const char *url = json_text(item, "url");
        char domain[256];
        classify_referrer(url, NULL, domain, sizeof(domain));
        if (!slug) continue;
        strbuf_printf(&items, "<li><a class=\"bio-link\" href=\"/%s\"><strong>", slug);
        strbuf_html(&items, title ? title : slug);
        strbuf_puts(&items, "</strong><span>");
        strbuf_html(&items, domain);
        strbuf_puts(&items, "</span></a></li>");
    }
    cJSON_Delete(root);
    char *items_html = strbuf_take(&items);

    char path[48];
    char title[64];
    char description[96];
    char initial[2] = { name[0], '\0' };
    snprintf(path, sizeof(path), "/bio/%s", name);
    snprintf(title, sizeof(title), "%s: all links", name);
    snprintf(description, sizeof(description), "Every link shared by %s, on one page.", name);
    const struct page page = { .file = "bio.html", .path = path, .title = title, .description = description };
    const struct web_var vars[] = { { "name", name }, { "initial", initial }, { "items", items_html } };
    int ret = send_page(connection, MHD_HTTP_OK, &page, vars, 3);
    free(items_html);
    return ret;
}

static int page_for_slug(struct MHD_Connection *connection, const char *slug, const char *file, const char *title) {
    if (!is_valid_slug(slug, MAX_SLUG_LENGTH)) return page_error(connection, MHD_HTTP_NOT_FOUND, "Nothing at this address", "This short link does not exist. Check it for typos.");
    char page_title[80];
    snprintf(page_title, sizeof(page_title), "%s /%s", title, slug);
    const struct page page = { .file = file, .path = "/", .title = page_title, .description = page_title, .robots = NO_INDEX };
    const struct web_var vars[] = { { "slug", slug } };
    return send_page(connection, MHD_HTTP_OK, &page, vars, 1);
}

int page_stats(struct MHD_Connection *connection, const char *slug, const char *client_ip) {
    if (scoped_rate_limit("read", client_ip, STATS_RATE_LIMIT) != 0) return too_many_requests(connection);
    if (is_valid_slug(slug, MAX_SLUG_LENGTH) && link_flags(slug) < 0) {
        return page_error(connection, MHD_HTTP_NOT_FOUND, "Nothing at this address", "This short link does not exist. Check it for typos.");
    }
    return page_for_slug(connection, slug, "stats.html", "Statistics for");
}

int page_manage(struct MHD_Connection *connection, const char *slug) {
    return page_for_slug(connection, slug, "manage.html", "Manage");
}

int page_note(struct MHD_Connection *connection, const char *id) {
    if (!is_valid_slug(id, 24U)) return page_error(connection, MHD_HTTP_NOT_FOUND, "No note here", "This address is not complete. Copy the whole link, including the part after #.");
    const struct page page = {
        .file = "note-open.html", .path = "/secret-note", .title = "Someone sent you a secret note",
        .description = "It can be opened once. After that it is gone.", .robots = NO_INDEX
    };
    const struct web_var vars[] = { { "id", id } };
    return send_page(connection, MHD_HTTP_OK, &page, vars, 1);
}

static const char *content_type_for(const char *name) {
    const char *dot = strrchr(name, '.');
    if (!dot) return "application/octet-stream";
    if (strcmp(dot, ".css") == 0) return "text/css; charset=utf-8";
    if (strcmp(dot, ".js") == 0) return "text/javascript; charset=utf-8";
    if (strcmp(dot, ".svg") == 0) return "image/svg+xml; charset=utf-8";
    if (strcmp(dot, ".woff2") == 0) return "font/woff2";
    return "application/octet-stream";
}

static int send_asset(struct MHD_Connection *connection, const char *name) {
    const struct web_asset *asset = strncmp(name, "pages/", 6) == 0 ? NULL : web_asset_find(name);
    if (!asset) return send_error(connection, MHD_HTTP_NOT_FOUND, "Asset not found");

    char etag[24];
    snprintf(etag, sizeof(etag), "\"%s\"", asset->version);
    const char *version = MHD_lookup_connection_value(connection, MHD_GET_ARGUMENT_KIND, "v");
    const char *known = MHD_lookup_connection_value(connection, MHD_HEADER_KIND, "If-None-Match");
    struct http_reply reply = {
        .etag = etag, .content_type = content_type_for(name),
        // Content at these addresses never changes, so browsers may keep it for good.
        // Fonts are linked from the stylesheet without a version: rename the file to replace one.
        .cache_control = strncmp(name, "fonts/", 6) == 0 ||
                         (version && strcmp(version, asset->version) == 0)
                             ? "public, max-age=31536000, immutable" : "no-cache"
    };
    if (known && strstr(known, asset->version)) return http_send(connection, MHD_HTTP_NOT_MODIFIED, &reply);
    reply.data = asset->data;
    reply.len = asset->len;
    return http_send(connection, MHD_HTTP_OK, &reply);
}

static int send_text_page(struct MHD_Connection *connection, const char *file, const char *type) {
    const struct web_var vars[] = { { "base", g_base_url } };
    char *text = web_render(file, vars, 1);
    if (!text) return send_error(connection, MHD_HTTP_INTERNAL_SERVER_ERROR, "Could not render the file");
    struct http_reply reply = {
        .data = text, .len = strlen(text), .owned = text, .content_type = type,
        .cache_control = "public, max-age=3600"
    };
    return http_send(connection, MHD_HTTP_OK, &reply);
}

int page_static(struct MHD_Connection *connection, const char *url, int *ret_out) {
    static const struct page pages[] = {
        { "home.html", "/", "Short links with QR codes, expiry and statistics",
          "Make a short link with a QR code, an end date, a password or a click limit, and see how often it is opened.", NULL, NULL },
        { "qr.html", "/qr-code-generator", "Free QR code generator for links, Wi-Fi and contacts",
          "Make a QR code for a link, a Wi-Fi network, a contact or any text. Pick colors and shape, then download SVG or PNG. Free, never expires.", NULL, NULL },
        { "note.html", "/secret-note", "Send a secret note that can be read once",
          "Write a password or a private message, share the link, and it disappears after the first read. Encrypted in your browser.", NULL, NULL },
        { "check.html", "/link-checker", "Link checker: see if a link is safe to open",
          "Paste a link you received. See the real site behind it, tricks used in fake addresses, and whether it is on a list of known phishing sites.", NULL, NULL },
        { "docs.html", "/docs", "API for short links and QR codes",
          "HTTP API to create short links, QR codes and statistics. Examples with curl and a console you can try in the browser.", NULL, NULL },
        { "privacy.html", "/privacy", "Privacy: what is stored and for how long",
          "What this link shortener stores about links and visitors, for how long, and what it never records.", NULL, NULL },
        { "links.html", "/links", "Links made on this device",
          "The short links you created in this browser, with statistics and settings.", NO_INDEX, NULL },
        { "admin.html", "/admin", "Admin", "Administration", NO_INDEX, NULL }
    };
    if (strcmp(url, "/admin") == 0 && MHD_lookup_connection_value(connection, MHD_GET_ARGUMENT_KIND, "key")) {
        *ret_out = page_error(connection, MHD_HTTP_BAD_REQUEST, "Do not put the key in the address",
                              "Addresses end up in logs and history. Open /admin and enter the key in the form.");
        return 1;
    }
    if (strcmp(url, "/") == 0 && g_public_shorten) {
        struct page home = pages[0];
        home.title = "Free link shortener, no account needed";
        home.description = "Shorten a link for free, without an account. Add a QR code, an end date, a password or a click limit, and see how often it is opened.";
        *ret_out = send_page(connection, MHD_HTTP_OK, &home, NULL, 0);
        return 1;
    }
    for (size_t i = 0; i < sizeof(pages) / sizeof(pages[0]); i++) {
        if (strcmp(url, pages[i].path) == 0) {
            *ret_out = send_page(connection, MHD_HTTP_OK, &pages[i], NULL, 0);
            return 1;
        }
    }

    if (strncmp(url, "/assets/", 8) == 0) *ret_out = send_asset(connection, url + 8);
    else if (strcmp(url, "/favicon.svg") == 0 || strcmp(url, "/favicon.ico") == 0) *ret_out = send_asset(connection, "favicon.svg");
    else if (strcmp(url, "/robots.txt") == 0) *ret_out = send_text_page(connection, "robots.txt", "text/plain; charset=utf-8");
    else if (strcmp(url, "/sitemap.xml") == 0) *ret_out = send_text_page(connection, "sitemap.xml", "application/xml; charset=utf-8");
    else if (strcmp(url, "/manifest.json") == 0) *ret_out = send_text_page(connection, "manifest.json", "application/manifest+json; charset=utf-8");
    else if (strcmp(url, "/openapi.json") == 0) *ret_out = send_text_page(connection, "openapi.json", "application/json; charset=utf-8");
    else return 0;
    return 1;
}
