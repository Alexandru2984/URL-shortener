#ifndef PAGES_H
#define PAGES_H

#include <microhttpd.h>

enum link_page { LINK_PAGE_INSPECT, LINK_PAGE_PREVIEW, LINK_PAGE_INTERSTITIAL };

// Fixed pages, assets and SEO files. Returns 1 when the path was handled.
int page_static(struct MHD_Connection *connection, const char *url, int *ret_out);

// Everything under /ro. Always answers.
int page_romanian(struct MHD_Connection *connection, const char *url, const char *client_ip);

int page_error(struct MHD_Connection *connection, unsigned int status, const char *title, const char *text);
int page_password(struct MHD_Connection *connection, const char *slug);
int page_link(struct MHD_Connection *connection, const char *slug, const char *client_ip, enum link_page kind);
int page_bio(struct MHD_Connection *connection, const char *profile, const char *client_ip);
int page_stats(struct MHD_Connection *connection, const char *slug, const char *client_ip);
int page_manage(struct MHD_Connection *connection, const char *slug);
int page_note(struct MHD_Connection *connection, const char *id);

#endif
