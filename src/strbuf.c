#include "strbuf.h"
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int reserve(struct strbuf *buf, size_t extra) {
    if (buf->failed || extra > SIZE_MAX / 4U || buf->len > SIZE_MAX / 4U) {
        buf->failed = 1;
        return -1;
    }
    size_t needed = buf->len + extra + 1U;
    if (needed <= buf->cap) return 0;
    size_t cap = buf->cap ? buf->cap * 2U : 1024U;
    if (cap < needed) cap = needed;
    char *grown = realloc(buf->data, cap);
    if (!grown) {
        buf->failed = 1;
        return -1;
    }
    buf->data = grown;
    buf->cap = cap;
    return 0;
}

void strbuf_add(struct strbuf *buf, const char *text, size_t len) {
    if (reserve(buf, len) != 0) return;
    memcpy(buf->data + buf->len, text, len);
    buf->len += len;
    buf->data[buf->len] = '\0';
}

void strbuf_puts(struct strbuf *buf, const char *text) {
    if (text) strbuf_add(buf, text, strlen(text));
}

void strbuf_html(struct strbuf *buf, const char *text) {
    if (!text) return;
    while (*text) {
        size_t plain = strcspn(text, "&<>\"'");
        strbuf_add(buf, text, plain);
        text += plain;
        switch (*text) {
            case '&': strbuf_puts(buf, "&amp;"); break;
            case '<': strbuf_puts(buf, "&lt;"); break;
            case '>': strbuf_puts(buf, "&gt;"); break;
            case '"': strbuf_puts(buf, "&quot;"); break;
            case '\'': strbuf_puts(buf, "&#39;"); break;
            default: return;
        }
        text++;
    }
}

void strbuf_printf(struct strbuf *buf, const char *format, ...) {
    va_list args;
    va_start(args, format);
    int needed = vsnprintf(NULL, 0, format, args);
    va_end(args);
    if (needed < 0 || reserve(buf, (size_t)needed) != 0) {
        buf->failed = 1;
        return;
    }
    va_start(args, format);
    vsnprintf(buf->data + buf->len, (size_t)needed + 1U, format, args);
    va_end(args);
    buf->len += (size_t)needed;
}

char *strbuf_take(struct strbuf *buf) {
    if (buf->failed || (!buf->data && reserve(buf, 0) != 0)) {
        free(buf->data);
        memset(buf, 0, sizeof(*buf));
        return NULL;
    }
    buf->data[buf->len] = '\0';
    char *result = buf->data;
    memset(buf, 0, sizeof(*buf));
    return result;
}
