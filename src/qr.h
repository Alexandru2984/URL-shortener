#ifndef QR_H
#define QR_H

#include <stddef.h>

// Generates a standards-compliant ISO/IEC 18004 QR Code as a self-contained SVG string.
// Caller must free() the returned string. Returns NULL on error or if text is too long.
char *qr_generate_svg(const char *text, int border_modules);

// Generates a themed SVG QR Code using validated #RRGGBB foreground/background colors.
char *qr_generate_svg_themed(const char *text, int border_modules,
                             const char *fg_hex, const char *bg_hex);

// Generates a 1200x630 Widescreen OpenGraph Social Banner SVG with embedded QR code and metadata.
// Caller must free() the returned string.
char *qr_generate_og_card_svg(const char *short_url, const char *slug_label,
                              const char *title_label, const char *domain_label,
                              const char *status_label, int total_visits);

#endif
