#ifndef QR_H
#define QR_H

#include <stddef.h>
#include <stdint.h>

#define QR_MAX_VERSION 20
#define QR_MAX_SIZE (17 + 4 * QR_MAX_VERSION)

enum qr_ecc { QR_ECC_L, QR_ECC_M, QR_ECC_Q, QR_ECC_H };
enum qr_shape { QR_SHAPE_SQUARE, QR_SHAPE_DOTS, QR_SHAPE_ROUNDED };

// QR_DARK_PATTERN marks dark modules of the fixed patterns that scanners search for.
enum qr_module { QR_LIGHT, QR_DARK, QR_DARK_PATTERN };

struct qr_code {
    int size;
    uint8_t modules[QR_MAX_SIZE][QR_MAX_SIZE]; // enum qr_module
};

struct qr_style {
    int border;       // quiet zone in modules, 0..12
    const char *fg;   // #RRGGBB; invalid values fall back to black on white
    const char *bg;
    enum qr_shape shape;
};

// Encodes text as an ISO/IEC 18004 symbol (byte mode, versions 1-20).
// Returns 0, or -1 when the text is empty or does not fit.
int qr_encode(const char *text, enum qr_ecc ecc, struct qr_code *out);

// Both return an allocated image, or NULL on failure.
char *qr_render_svg(const struct qr_code *qr, const struct qr_style *style);
unsigned char *qr_render_png(const struct qr_code *qr, const struct qr_style *style,
                             int target_pixels, size_t *len_out);

// Shorthand used for short links: error correction M, square modules.
char *qr_generate_svg(const char *text, int border_modules);
char *qr_generate_svg_themed(const char *text, int border_modules,
                             const char *fg_hex, const char *bg_hex);

#endif
