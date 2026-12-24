#ifndef IMAGES_H
#define IMAGES_H

#include <cjson/cJSON.h>
#include <microhttpd.h>

// Serves /qr/, /og/, /badge/ and the PNG icons. Returns 1 when the path was handled.
int image_route(struct MHD_Connection *connection, const char *url, const char *client_ip, int *ret_out);

// POST /api/qr: any text, sent in the body so Wi-Fi passwords and contacts stay out of URLs.
int image_custom_qr(struct MHD_Connection *connection, const char *client_ip, const cJSON *json);

#endif
