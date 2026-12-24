#include "pages.h"
#include "db.h"
#include "extras.h"
#include "http.h"
#include "i18n.h"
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

// Texts and paths are the English ones; send_page translates them. A page that search engines
// may index has a fixed address in each language. The others follow the visitor's browser.
struct page {
    const char *file;
    const char *path;         // canonical path
    const char *title;
    const char *description;
    const char *robots;       // NULL = indexable
    const char *image;        // social image path, NULL = site card
    int english_only;
};

static enum lang visitor_lang(struct MHD_Connection *connection) {
    const char *chosen = MHD_lookup_connection_value(connection, MHD_GET_ARGUMENT_KIND, "lang");
    if (chosen && strcmp(chosen, "ro") == 0) return LANG_RO;
    if (chosen && strcmp(chosen, "en") == 0) return LANG_EN;
    return lang_from_header(MHD_lookup_connection_value(connection, MHD_HEADER_KIND, "Accept-Language"));
}

// The Romanian address of an English path, or NULL when the page has only one address.
static const char *romanian_path(const char *path) {
    const char *translated = tr(LANG_RO, path);
    return translated != path ? translated : NULL;
}

static void add_language_link(struct strbuf *out, enum lang lang, const char *address) {
    strbuf_printf(out, "<a class=\"top-link lang\" id=\"language\" href=\"%s\" hreflang=\"%s\" lang=\"%s\">%s</a>",
                  address, lang_code(lang), lang_code(lang), lang == LANG_RO ? "Română" : "English");
}

static int send_page(struct MHD_Connection *connection, unsigned int status, enum lang lang,
                     const struct page *page, const struct web_var *extra, size_t extra_count) {
    char canonical[MAX_FULL_URL_LEN];
    char image[MAX_FULL_URL_LEN];
    const char *romanian = page->robots || page->english_only ? NULL : romanian_path(page->path);
    snprintf(canonical, sizeof(canonical), "%s%s", g_base_url, lang == LANG_RO && romanian ? romanian : page->path);
    snprintf(image, sizeof(image), "%s%s", g_base_url, page->image ? page->image : tr(lang, "/og.png"));
    const char *scheme = strstr(g_base_url, "://");

    struct strbuf alternates = {0};
    struct strbuf language_link = {0};
    struct strbuf catalog = {0};
    enum lang other = lang == LANG_RO ? LANG_EN : LANG_RO;
    if (romanian) {
        strbuf_printf(&alternates,
                      "<link rel=\"alternate\" hreflang=\"en\" href=\"%s%s\">\n"
                      "<link rel=\"alternate\" hreflang=\"ro\" href=\"%s%s\">\n"
                      "<link rel=\"alternate\" hreflang=\"x-default\" href=\"%s%s\">\n",
                      g_base_url, page->path, g_base_url, romanian, g_base_url, page->path);
        add_language_link(&language_link, other, other == LANG_RO ? romanian : page->path);
    } else if (!page->english_only) {
        add_language_link(&language_link, other, other == LANG_RO ? "?lang=ro" : "?lang=en");
    }
    const struct web_asset *texts = lang == LANG_RO ? web_asset_find("js/ro.js") : NULL;
    if (texts) {
        strbuf_printf(&catalog, "<link rel=\"preload\" href=\"/assets/fonts/sans-ext.woff2\" as=\"font\" type=\"font/woff2\" crossorigin>\n"
                                "<script src=\"/assets/%s?v=%s\" defer></script>\n", texts->name, texts->version);
    }
    char *alternates_html = strbuf_take(&alternates);
    char *language_html = strbuf_take(&language_link);
    char *catalog_html = strbuf_take(&catalog);

    struct web_var vars[MAX_PAGE_VARS] = {
        { "title", tr(lang, page->title) }, { "description", tr(lang, page->description) },
        { "canonical", canonical }, { "image", image }, { "base", g_base_url },
        { "host", scheme ? scheme + 3 : g_base_url },
        { "robots", page->robots ? page->robots : "index, follow" },
        { "public", g_public_shorten ? "1" : "0" }, { "lang", lang_code(lang) },
        { "alternates", alternates_html }, { "language_link", language_html }, { "catalog", catalog_html }
    };
    size_t count = 12;
    for (size_t i = 0; i < extra_count && count < MAX_PAGE_VARS; i++) vars[count++] = extra[i];

    char *html = web_render(page->file, lang, vars, count);
    free(alternates_html);
    free(language_html);
    free(catalog_html);
    if (!html) return send_error(connection, MHD_HTTP_INTERNAL_SERVER_ERROR, "Could not render the page");
    struct http_reply reply = {
        .data = html, .len = strlen(html), .owned = html, .content_type = "text/html; charset=utf-8",
        .cache_control = page->robots ? NULL : "no-cache",
        .retry_after = status == MHD_HTTP_TOO_MANY_REQUESTS ? "60" : NULL
    };
    return http_send(connection, status, &reply);
}

static int send_error_page(struct MHD_Connection *connection, enum lang lang, unsigned int status,
                           const char *title, const char *text) {
    char code[8];
    snprintf(code, sizeof(code), "%u", status);
    const struct page page = { .file = "error.html", .path = "/", .title = title, .description = text, .robots = NO_INDEX };
    const struct web_var vars[] = { { "code", code }, { "text", tr(lang, text) } };
    return send_page(connection, status, lang, &page, vars, 2);
}

int page_error(struct MHD_Connection *connection, unsigned int status, const char *title, const char *text) {
    return send_error_page(connection, visitor_lang(connection), status, title, text);
}

static int link_not_found(struct MHD_Connection *connection, enum lang lang) {
    return send_error_page(connection, lang, MHD_HTTP_NOT_FOUND, "Nothing at this address", "This short link does not exist. Check it for typos.");
}

static int too_many_requests(struct MHD_Connection *connection, enum lang lang) {
    return send_error_page(connection, lang, MHD_HTTP_TOO_MANY_REQUESTS, "Slow down a little", "Too many requests from your network. Wait a minute and reload.");
}

int page_password(struct MHD_Connection *connection, const char *slug) {
    const struct page page = {
        .file = "password.html", .path = "/", .title = "Password required",
        .description = "This short link is protected with a password.", .robots = NO_INDEX
    };
    const struct web_var vars[] = { { "slug", slug } };
    return send_page(connection, MHD_HTTP_OK, visitor_lang(connection), &page, vars, 1);
}

static const char *json_text(const cJSON *json, const char *key) {
    const char *value = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(json, key));
    return value && value[0] ? value : NULL;
}

static int json_true(const cJSON *json, const char *key) {
    return cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(json, key));
}

static void add_fact(struct strbuf *out, enum lang lang, const char *name, const char *value) {
    strbuf_puts(out, "<div><dt>");
    strbuf_html(out, tr(lang, name));
    strbuf_puts(out, "</dt><dd>");
    strbuf_html(out, tr(lang, value));
    strbuf_puts(out, "</dd></div>");
}

// Database timestamps are "YYYY-MM-DD HH:MM:SS" in UTC; the script localizes them.
static void add_date_fact(struct strbuf *out, enum lang lang, const char *name, const char *value) {
    if (!value || strlen(value) < 19U) return;
    strbuf_puts(out, "<div><dt>");
    strbuf_html(out, tr(lang, name));
    strbuf_printf(out, "</dt><dd><time datetime=\"%.10sT%.8sZ\">%.16s UTC</time></dd></div>", value, value + 11, value);
}

static int send_link_page(struct MHD_Connection *connection, enum lang lang, const char *slug,
                          const char *client_ip, enum link_page kind) {
    if (!is_valid_slug(slug, MAX_SLUG_LENGTH)) return link_not_found(connection, lang);
    if (scoped_rate_limit("read", client_ip, STATS_RATE_LIMIT) != 0) return too_many_requests(connection, lang);

    char *text = get_link_inspect_json(slug);
    cJSON *info = text ? cJSON_Parse(text) : NULL;
    free(text);
    if (!info) return link_not_found(connection, lang);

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
    add_fact(&facts, lang, "Status", status_label);
    if (locked) add_fact(&facts, lang, "Protection", "Password required");
    if (domain) add_fact(&facts, lang, "Encrypted connection", target && strncmp(target, "https:", 6) == 0 ? "Yes, HTTPS" : "No, plain HTTP");
    int listed = target && is_threat_url(target);
    if (target && threats_count() > 0) add_fact(&facts, lang, "Phishing list", listed ? "This site is listed" : "Not listed");
    int reported = public_link_reports(slug) > 0;
    if (reported) add_fact(&facts, lang, "Reports", "Yes, not reviewed yet");
    if (routed) add_fact(&facts, lang, "Routing", "May open a different page depending on device, country or time");
    const cJSON *visits = cJSON_GetObjectItemCaseSensitive(info, "total_visits");
    if (cJSON_IsNumber(visits)) {
        char number[32];
        snprintf(number, sizeof(number), "%d", visits->valueint);
        add_fact(&facts, lang, "Visits", number);
    }
    add_date_fact(&facts, lang, "Created", json_text(info, "created_at"));
    add_date_fact(&facts, lang, "Expires", json_text(info, "expires_at"));
    add_date_fact(&facts, lang, "Opens", json_text(info, "activates_at"));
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
    else if (domain) snprintf(page_title, sizeof(page_title), "%s %.160s", tr(lang, "Link to"), domain);
    else snprintf(page_title, sizeof(page_title), "%s /%s", tr(lang, "Short link"), slug);
    if (!is_valid_text(page_title)) snprintf(page_title, sizeof(page_title), "%s /%s", tr(lang, "Short link"), slug);
    if (domain) snprintf(description, sizeof(description), "%s %s.", tr(lang, "This short link goes to"), domain);
    else snprintf(description, sizeof(description), "%s", tr(lang, locked ? "This short link is protected with a password." : "This short link is not active."));

    const char *lead = listed ? "Warning: reported as a phishing site" :
                       reported ? "Someone reported this link. It goes to" :
                       kind == LINK_PAGE_INTERSTITIAL ? "You are about to leave for" : "This short link goes to";
    const struct page page = {
        .file = "link.html", .path = path, .title = page_title, .description = description,
        .robots = NO_INDEX, .image = image
    };
    const struct web_var vars[] = {
        { "slug", slug }, { "lead", tr(lang, lead) }, { "facts", facts_html },
        { "domain", domain ? domain : tr(lang, locked ? "a protected page" : "nowhere right now") },
        { "target", target ? target : locked ? tr(lang, "The address is shown after the password.") : description },
        { "continue_url", is_active ? continue_url : tr(lang, "/") },
        { "continue_label", tr(lang, !is_active ? "Go to the start page" : locked ? "Enter the password" :
                             listed || reported ? "Continue anyway" : "Continue") }
    };
    int ret = send_page(connection, MHD_HTTP_OK, lang, &page, vars, sizeof(vars) / sizeof(vars[0]));
    free(facts_html);
    cJSON_Delete(info);
    return ret;
}

int page_link(struct MHD_Connection *connection, const char *slug, const char *client_ip, enum link_page kind) {
    return send_link_page(connection, visitor_lang(connection), slug, client_ip, kind);
}

int page_bio(struct MHD_Connection *connection, const char *profile, const char *client_ip) {
    enum lang lang = visitor_lang(connection);
    char name[32];
    size_t len = strlen(profile);
    int is_card = len > 4U && strcmp(profile + len - 4U, ".vcf") == 0;
    if (is_card) len -= 4U;
    if (len >= sizeof(name)) len = 0;
    memcpy(name, profile, len);
    name[len] = '\0';
    if (!is_valid_slug(name, 24U)) return page_error(connection, MHD_HTTP_NOT_FOUND, "No page here", "This name is not valid.");
    if (scoped_rate_limit("read", client_ip, STATS_RATE_LIMIT) != 0) return too_many_requests(connection, lang);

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
    char description[160];
    char initial[2] = { name[0], '\0' };
    snprintf(path, sizeof(path), "/bio/%s", name);
    snprintf(title, sizeof(title), "%s: %s", name, tr(lang, "all links"));
    snprintf(description, sizeof(description), "%s %s, %s.", tr(lang, "Every link shared by"), name, tr(lang, "on one page"));
    const struct page page = { .file = "bio.html", .path = path, .title = title, .description = description };
    const struct web_var vars[] = { { "name", name }, { "initial", initial }, { "items", items_html } };
    int ret = send_page(connection, MHD_HTTP_OK, lang, &page, vars, 3);
    free(items_html);
    return ret;
}

static int page_for_slug(struct MHD_Connection *connection, enum lang lang, const char *slug,
                         const char *file, const char *title) {
    if (!is_valid_slug(slug, MAX_SLUG_LENGTH)) return link_not_found(connection, lang);
    char page_title[80];
    snprintf(page_title, sizeof(page_title), "%s /%s", tr(lang, title), slug);
    const struct page page = { .file = file, .path = "/", .title = page_title, .description = page_title, .robots = NO_INDEX };
    const struct web_var vars[] = { { "slug", slug } };
    return send_page(connection, MHD_HTTP_OK, lang, &page, vars, 1);
}

static int send_stats_page(struct MHD_Connection *connection, enum lang lang, const char *slug, const char *client_ip) {
    if (scoped_rate_limit("read", client_ip, STATS_RATE_LIMIT) != 0) return too_many_requests(connection, lang);
    if (is_valid_slug(slug, MAX_SLUG_LENGTH) && link_flags(slug) < 0) return link_not_found(connection, lang);
    return page_for_slug(connection, lang, slug, "stats.html", "Statistics for");
}

int page_stats(struct MHD_Connection *connection, const char *slug, const char *client_ip) {
    return send_stats_page(connection, visitor_lang(connection), slug, client_ip);
}

int page_manage(struct MHD_Connection *connection, const char *slug) {
    return page_for_slug(connection, visitor_lang(connection), slug, "manage.html", "Manage");
}

int page_note(struct MHD_Connection *connection, const char *id) {
    if (!is_valid_slug(id, 24U)) return page_error(connection, MHD_HTTP_NOT_FOUND, "No note here", "This address is not complete. Copy the whole link, including the part after #.");
    const struct page page = {
        .file = "note-open.html", .path = "/secret-note", .title = "Someone sent you a secret note",
        .description = "It can be opened once. After that it is gone.", .robots = NO_INDEX
    };
    const struct web_var vars[] = { { "id", id } };
    return send_page(connection, MHD_HTTP_OK, visitor_lang(connection), &page, vars, 1);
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

static int send_public_text(struct MHD_Connection *connection, char *text, const char *type) {
    if (!text) return send_error(connection, MHD_HTTP_INTERNAL_SERVER_ERROR, "Could not render the file");
    struct http_reply reply = {
        .data = text, .len = strlen(text), .owned = text, .content_type = type,
        .cache_control = "public, max-age=3600"
    };
    return http_send(connection, MHD_HTTP_OK, &reply);
}

static int send_text_page(struct MHD_Connection *connection, enum lang lang, const char *file, const char *type) {
    const struct web_var vars[] = { { "base", g_base_url } };
    return send_public_text(connection, web_render(file, lang, vars, 1), type);
}

static const struct page static_pages[] = {
    { "home.html", "/", "Short links with QR codes, expiry and statistics",
      "Make a short link with a QR code, an end date, a password or a click limit, and see how often it is opened.", NULL, NULL, 0 },
    { "qr.html", "/qr-code-generator", "Free QR code generator for links, Wi-Fi and contacts",
      "Make a QR code for a link, a Wi-Fi network, a contact or any text. Pick colors and shape, then download SVG or PNG. Free, never expires.", NULL, NULL, 0 },
    { "note.html", "/secret-note", "Send a secret note that can be read once",
      "Write a password or a private message, share the link, and it disappears after the first read. Encrypted in your browser.", NULL, NULL, 0 },
    { "check.html", "/link-checker", "Link checker: see if a link is safe to open",
      "Paste a link you received. See the real site behind it, tricks used in fake addresses, and whether it is on a list of known phishing sites.", NULL, NULL, 0 },
    { "docs.html", "/docs", "API for short links and QR codes",
      "HTTP API to create short links, QR codes and statistics. Examples with curl and a console you can try in the browser.", NULL, NULL, 1 },
    { "privacy.html", "/privacy", "Privacy: what is stored and for how long",
      "What this link shortener stores about links and visitors, for how long, and what it never records.", NULL, NULL, 0 },
    { "rules.html", "/rules", "Rules: which links are not allowed",
      "What you may shorten here, which links are closed, and how to report one.", NULL, NULL, 0 },
    { "links.html", "/links", "Links made on this device",
      "The short links you created in this browser, with statistics and settings.", NO_INDEX, NULL, 0 },
    { "admin.html", "/admin", "Admin", "Administration", NO_INDEX, NULL, 1 }
};
#define STATIC_PAGE_COUNT (sizeof(static_pages) / sizeof(static_pages[0]))

static int send_static_page(struct MHD_Connection *connection, enum lang lang, const struct page *source) {
    struct page page = *source;
    if (strcmp(page.path, "/") == 0 && g_public_shorten) {
        page.title = "Free link shortener, no account needed";
        page.description = "Shorten a link for free, without an account. Add a QR code, an end date, a password or a click limit, and see how often it is opened.";
    }
    return send_page(connection, MHD_HTTP_OK, page.english_only ? LANG_EN : lang, &page, NULL, 0);
}

static int send_sitemap(struct MHD_Connection *connection) {
    struct strbuf out = {0};
    strbuf_puts(&out, "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<urlset xmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9\" "
                      "xmlns:xhtml=\"http://www.w3.org/1999/xhtml\">\n");
    for (size_t i = 0; i < STATIC_PAGE_COUNT; i++) {
        const char *path = static_pages[i].path;
        const char *romanian = romanian_path(path);
        if (static_pages[i].robots) continue;
        for (int lang = LANG_EN; lang <= (romanian ? LANG_RO : LANG_EN); lang++) {
            strbuf_printf(&out, "<url><loc>%s%s</loc>", g_base_url, lang == LANG_RO ? romanian : path);
            if (romanian) {
                strbuf_printf(&out, "<xhtml:link rel=\"alternate\" hreflang=\"en\" href=\"%s%s\"/>"
                                    "<xhtml:link rel=\"alternate\" hreflang=\"ro\" href=\"%s%s\"/>",
                              g_base_url, path, g_base_url, romanian);
            }
            strbuf_puts(&out, "</url>\n");
        }
    }
    strbuf_puts(&out, "</urlset>\n");
    return send_public_text(connection, strbuf_take(&out), "application/xml; charset=utf-8");
}

int page_romanian(struct MHD_Connection *connection, const char *url, const char *client_ip) {
    static const char *const by_slug[] = { "/stats/", "/manage/", "/inspect/" };
    const struct page *page = NULL;
    const char *slug = "";
    char english[96] = {0};
    if (strcmp(url, "/ro/") == 0) url = "/ro";

    for (size_t i = 0; i < STATIC_PAGE_COUNT && !page; i++) {
        const char *path = romanian_path(static_pages[i].path);
        if (path && strcmp(url, path) == 0) page = &static_pages[i];
    }
    if (page) snprintf(english, sizeof(english), "%s", page->path);
    for (size_t i = 0; i < sizeof(by_slug) / sizeof(by_slug[0]) && !page; i++) {
        const char *prefix = tr(LANG_RO, by_slug[i]);
        size_t len = strlen(prefix);
        if (strncmp(url, prefix, len) != 0 || !is_valid_slug(url + len, MAX_SLUG_LENGTH)) continue;
        slug = url + len;
        snprintf(english, sizeof(english), "%s%s", by_slug[i], slug);
    }

    const char *chosen = MHD_lookup_connection_value(connection, MHD_GET_ARGUMENT_KIND, "lang");
    if (english[0] && chosen && strcmp(chosen, "en") == 0) {
        char location[MAX_FULL_URL_LEN];
        snprintf(location, sizeof(location), "%s%s?lang=en", g_base_url, english);
        return send_redirect(connection, MHD_HTTP_FOUND, location);
    }
    if (page) return send_static_page(connection, LANG_RO, page);
    if (strncmp(english, "/stats/", 7) == 0) return send_stats_page(connection, LANG_RO, slug, client_ip);
    if (strncmp(english, "/manage/", 8) == 0) return page_for_slug(connection, LANG_RO, slug, "manage.html", "Manage");
    if (strncmp(english, "/inspect/", 9) == 0) return send_link_page(connection, LANG_RO, slug, client_ip, LINK_PAGE_INSPECT);
    if (strcmp(url, "/ro/manifest.json") == 0) return send_text_page(connection, LANG_RO, "manifest.json", "application/manifest+json; charset=utf-8");
    return send_error_page(connection, LANG_RO, MHD_HTTP_NOT_FOUND, "Nothing at this address", "This page or short link does not exist. Check it for typos.");
}

int page_static(struct MHD_Connection *connection, const char *url, int *ret_out) {
    if (strcmp(url, "/admin") == 0 && MHD_lookup_connection_value(connection, MHD_GET_ARGUMENT_KIND, "key")) {
        *ret_out = page_error(connection, MHD_HTTP_BAD_REQUEST, "Do not put the key in the address",
                              "Addresses end up in logs and history. Open /admin and enter the key in the form.");
        return 1;
    }
    for (size_t i = 0; i < STATIC_PAGE_COUNT; i++) {
        if (strcmp(url, static_pages[i].path) == 0) {
            *ret_out = send_static_page(connection, static_pages[i].robots ? visitor_lang(connection) : LANG_EN, &static_pages[i]);
            return 1;
        }
    }

    if (strncmp(url, "/assets/", 8) == 0) *ret_out = send_asset(connection, url + 8);
    else if (strcmp(url, "/favicon.svg") == 0 || strcmp(url, "/favicon.ico") == 0) *ret_out = send_asset(connection, "favicon.svg");
    else if (strcmp(url, "/robots.txt") == 0) *ret_out = send_text_page(connection, LANG_EN, "robots.txt", "text/plain; charset=utf-8");
    else if (strcmp(url, "/sitemap.xml") == 0) *ret_out = send_sitemap(connection);
    else if (strcmp(url, "/manifest.json") == 0) *ret_out = send_text_page(connection, LANG_EN, "manifest.json", "application/manifest+json; charset=utf-8");
    else if (strcmp(url, "/openapi.json") == 0) *ret_out = send_text_page(connection, LANG_EN, "openapi.json", "application/json; charset=utf-8");
    else return 0;
    return 1;
}
