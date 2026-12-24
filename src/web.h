#ifndef WEB_H
#define WEB_H

#include "i18n.h"
#include <stddef.h>

struct web_asset {
    const char *name;           // path relative to web/
    const unsigned char *data;  // NUL terminated
    size_t len;
    const char *version;        // content hash
};

extern const struct web_asset k_web_assets[];
extern const size_t k_web_asset_count;

struct web_var {
    const char *name;
    const char *value;
};

const struct web_asset *web_asset_find(const char *name);

// Renders web/pages/<page>. Supported tags:
//   {{name}}        value, HTML-escaped
//   {{{name}}}      value inserted as is; only for markup built by the server
//   {{>file.html}}  another page file, rendered with the same values
//   {{@js/home.js}} versioned URL of an asset
//   {{_Some text}}  text or address in the language of the page, inserted as is (see i18n.c)
// Unknown names render as an empty string. The caller frees the result.
char *web_render(const char *page, enum lang lang, const struct web_var *vars, size_t var_count);

#endif
