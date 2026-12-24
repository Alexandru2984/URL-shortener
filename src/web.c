#include "web.h"
#include "i18n.h"
#include "strbuf.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_INCLUDE_DEPTH 4

const struct web_asset *web_asset_find(const char *name) {
    for (size_t i = 0; i < k_web_asset_count; i++) {
        if (strcmp(k_web_assets[i].name, name) == 0) return &k_web_assets[i];
    }
    return NULL;
}

static const char *find_var(const char *name, const struct web_var *vars, size_t count) {
    for (size_t i = 0; i < count; i++) {
        if (strcmp(vars[i].name, name) == 0) return vars[i].value ? vars[i].value : "";
    }
    return "";
}

static void render_into(struct strbuf *out, const char *page, enum lang lang,
                        const struct web_var *vars, size_t count, int depth) {
    char path[96];
    snprintf(path, sizeof(path), "pages/%s", page);
    const struct web_asset *asset = web_asset_find(path);
    if (!asset || depth > MAX_INCLUDE_DEPTH) {
        out->failed = 1;
        return;
    }

    const char *cursor = (const char *)asset->data;
    const char *open;
    while ((open = strstr(cursor, "{{")) != NULL) {
        strbuf_add(out, cursor, (size_t)(open - cursor));
        int raw = open[2] == '{';
        const char *start = open + (raw ? 3 : 2);
        const char *close = strstr(start, raw ? "}}}" : "}}");
        size_t len = close ? (size_t)(close - start) : 0;
        char tag[512];
        if (!close || len == 0 || len >= sizeof(tag)) {
            out->failed = 1;
            return;
        }
        memcpy(tag, start, len);
        tag[len] = '\0';

        if (raw) {
            strbuf_puts(out, find_var(tag, vars, count));
        } else if (tag[0] == '>') {
            render_into(out, tag + 1, lang, vars, count, depth + 1);
        } else if (tag[0] == '_') {
            strbuf_puts(out, tr(lang, tag + 1));
        } else if (tag[0] == '@') {
            const struct web_asset *target = web_asset_find(tag + 1);
            if (!target) out->failed = 1;
            else strbuf_printf(out, "/assets/%s?v=%s", target->name, target->version);
        } else {
            strbuf_html(out, find_var(tag, vars, count));
        }
        cursor = close + (raw ? 3 : 2);
    }
    strbuf_puts(out, cursor);
}

char *web_render(const char *page, enum lang lang, const struct web_var *vars, size_t var_count) {
    struct strbuf out = {0};
    render_into(&out, page, lang, vars, var_count, 0);
    return strbuf_take(&out);
}
