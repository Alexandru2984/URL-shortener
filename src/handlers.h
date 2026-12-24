#ifndef HANDLERS_H
#define HANDLERS_H

#include <microhttpd.h>

// Call once before the daemon starts; worker threads only read the state it sets.
void handlers_init(void);

enum MHD_Result handle_request(void *cls, struct MHD_Connection *connection,
                               const char *url, const char *method,
                               const char *version, const char *upload_data,
                               size_t *upload_data_size, void **con_cls);

void request_completed(void *cls, struct MHD_Connection *connection,
                       void **con_cls, enum MHD_RequestTerminationCode toe);

#endif
