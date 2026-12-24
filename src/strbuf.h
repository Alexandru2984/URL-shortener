#ifndef STRBUF_H
#define STRBUF_H

#include <stddef.h>

// Growable string. Errors are sticky: check once, when taking the result.
struct strbuf {
    char *data;
    size_t len;
    size_t cap;
    int failed;
};

void strbuf_add(struct strbuf *buf, const char *text, size_t len);
void strbuf_puts(struct strbuf *buf, const char *text);
void strbuf_html(struct strbuf *buf, const char *text);
void strbuf_printf(struct strbuf *buf, const char *format, ...) __attribute__((format(printf, 2, 3)));

// Returns the finished string (caller frees) or NULL if any step failed.
char *strbuf_take(struct strbuf *buf);

#endif
