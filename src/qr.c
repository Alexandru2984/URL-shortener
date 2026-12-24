#include "qr.h"
#include "png.h"
#include "strbuf.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define QR_MAX_CODEWORDS 1085

// ISO/IEC 18004 tables, indexed by [error correction level][version - 1].
static const uint8_t k_ecc_per_block[4][QR_MAX_VERSION] = {
    {  7, 10, 15, 20, 26, 18, 20, 24, 30, 18, 20, 24, 26, 30, 22, 24, 28, 30, 28, 28 },
    { 10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26, 26 },
    { 13, 22, 18, 26, 18, 24, 18, 22, 20, 24, 28, 26, 24, 20, 30, 24, 28, 28, 26, 30 },
    { 17, 28, 22, 16, 22, 28, 26, 26, 24, 28, 24, 28, 22, 24, 24, 30, 28, 28, 26, 28 }
};
static const uint8_t k_block_count[4][QR_MAX_VERSION] = {
    { 1, 1, 1, 1, 1, 2, 2, 2, 2, 4,  4,  4,  4,  4,  6,  6,  6,  6,  7,  8 },
    { 1, 1, 1, 2, 2, 4, 4, 4, 5, 5,  5,  8,  9,  9, 10, 10, 11, 13, 14, 16 },
    { 1, 1, 2, 2, 4, 4, 6, 6, 8, 8,  8, 10, 12, 16, 12, 17, 16, 18, 21, 20 },
    { 1, 1, 2, 4, 4, 4, 5, 6, 8, 8, 11, 11, 16, 16, 18, 16, 19, 21, 25, 25 }
};
static const uint8_t k_format_level[4] = { 1, 0, 3, 2 };

struct qr_canvas {
    int size;
    uint8_t dark[QR_MAX_SIZE][QR_MAX_SIZE];
    uint8_t fixed[QR_MAX_SIZE][QR_MAX_SIZE];
};

static uint8_t gf256_mul(uint8_t x, uint8_t y) {
    uint8_t z = 0;
    for (int i = 7; i >= 0; i--) {
        z = (uint8_t)((z << 1) ^ ((z >> 7) * 0x11D));
        z ^= (uint8_t)(((y >> i) & 1) * x);
    }
    return z;
}

static void rs_generator(int degree, uint8_t *gen) {
    memset(gen, 0, (size_t)degree);
    gen[degree - 1] = 1U;
    uint8_t root = 1U;
    for (int i = 0; i < degree; i++) {
        for (int j = 0; j < degree; j++) {
            gen[j] = gf256_mul(gen[j], root);
            if (j + 1 < degree) gen[j] ^= gen[j + 1];
        }
        root = gf256_mul(root, 0x02U);
    }
}

static void rs_remainder(const uint8_t *data, int data_len, const uint8_t *gen,
                         int degree, uint8_t *result) {
    memset(result, 0, (size_t)degree);
    for (int i = 0; i < data_len; i++) {
        uint8_t factor = data[i] ^ result[0];
        memmove(result, result + 1, (size_t)(degree - 1));
        result[degree - 1] = 0;
        for (int j = 0; j < degree; j++) result[j] ^= gf256_mul(gen[j], factor);
    }
}

// Codewords available in a version once every function pattern is subtracted.
static int raw_codewords(int version) {
    int modules = (16 * version + 128) * version + 64;
    if (version >= 2) {
        int align = version / 7 + 2;
        modules -= (25 * align - 10) * align - 55;
        if (version >= 7) modules -= 36;
    }
    return modules / 8;
}

static int data_codewords(int version, enum qr_ecc ecc) {
    return raw_codewords(version) - k_ecc_per_block[ecc][version - 1] * k_block_count[ecc][version - 1];
}

static void append_bits(uint8_t *buf, int *bit_len, unsigned int val, int num_bits) {
    for (int i = num_bits - 1; i >= 0; i--) {
        if ((val >> (unsigned int)i) & 1U) buf[*bit_len >> 3] |= (uint8_t)(1U << (7 - (*bit_len & 7)));
        (*bit_len)++;
    }
}

static void set_fixed(struct qr_canvas *c, int x, int y, int is_dark) {
    if (x < 0 || y < 0 || x >= c->size || y >= c->size) return;
    c->dark[y][x] = is_dark ? 1U : 0U;
    c->fixed[y][x] = 1U;
}

static int chebyshev(int dx, int dy) {
    return abs(dx) > abs(dy) ? abs(dx) : abs(dy);
}

static void draw_format(struct qr_canvas *c, enum qr_ecc ecc, int mask) {
    int data = (k_format_level[ecc] << 3) | mask;
    int rem = data;
    for (int i = 0; i < 10; i++) rem = (rem << 1) ^ ((rem >> 9) * 0x537);
    int bits = ((data << 10) | rem) ^ 0x5412;

    for (int i = 0; i <= 5; i++) set_fixed(c, 8, i, (bits >> i) & 1);
    set_fixed(c, 8, 7, (bits >> 6) & 1);
    set_fixed(c, 8, 8, (bits >> 7) & 1);
    set_fixed(c, 7, 8, (bits >> 8) & 1);
    for (int i = 9; i < 15; i++) set_fixed(c, 14 - i, 8, (bits >> i) & 1);
    for (int i = 0; i < 8; i++) set_fixed(c, c->size - 1 - i, 8, (bits >> i) & 1);
    for (int i = 8; i < 15; i++) set_fixed(c, 8, c->size - 15 + i, (bits >> i) & 1);
    set_fixed(c, 8, c->size - 8, 1);
}

static void draw_function_patterns(struct qr_canvas *c, int version, enum qr_ecc ecc) {
    int size = c->size;
    for (int i = 0; i < size; i++) {
        set_fixed(c, 6, i, i % 2 == 0);
        set_fixed(c, i, 6, i % 2 == 0);
    }
    const int centers[3][2] = { { 3, 3 }, { size - 4, 3 }, { 3, size - 4 } };
    for (int f = 0; f < 3; f++) {
        for (int dy = -4; dy <= 4; dy++) {
            for (int dx = -4; dx <= 4; dx++) {
                int dist = chebyshev(dx, dy);
                set_fixed(c, centers[f][0] + dx, centers[f][1] + dy, dist != 2 && dist != 4);
            }
        }
    }

    if (version >= 2) {
        int count = version / 7 + 2;
        int step = (version * 4 + count * 2 + 1) / (count * 2 - 2) * 2;
        int positions[8] = { 6 };
        for (int i = count - 1, pos = size - 7; i >= 1; i--, pos -= step) positions[i] = pos;
        for (int i = 0; i < count; i++) {
            for (int j = 0; j < count; j++) {
                if ((i == 0 && j == 0) || (i == 0 && j == count - 1) || (i == count - 1 && j == 0)) continue;
                for (int dy = -2; dy <= 2; dy++) {
                    for (int dx = -2; dx <= 2; dx++) {
                        set_fixed(c, positions[i] + dx, positions[j] + dy, chebyshev(dx, dy) != 1);
                    }
                }
            }
        }
    }

    draw_format(c, ecc, 0);
    if (version >= 7) {
        int rem = version;
        for (int i = 0; i < 12; i++) rem = (rem << 1) ^ ((rem >> 11) * 0x1F25);
        int bits = (version << 12) | rem;
        for (int i = 0; i < 18; i++) {
            int a = size - 11 + i % 3;
            int b = i / 3;
            set_fixed(c, a, b, (bits >> i) & 1);
            set_fixed(c, b, a, (bits >> i) & 1);
        }
    }
}

static int mask_bit(int mask, int x, int y) {
    switch (mask) {
        case 0: return (x + y) % 2 == 0;
        case 1: return y % 2 == 0;
        case 2: return x % 3 == 0;
        case 3: return (x + y) % 3 == 0;
        case 4: return (y / 2 + x / 3) % 2 == 0;
        case 5: return (x * y) % 2 + (x * y) % 3 == 0;
        case 6: return ((x * y) % 2 + (x * y) % 3) % 2 == 0;
        default: return ((x + y) % 2 + (x * y) % 3) % 2 == 0;
    }
}

static int run_penalty(const struct qr_canvas *c, int vertical) {
    int penalty = 0;
    for (int a = 0; a < c->size; a++) {
        int color = -1;
        int run = 0;
        for (int b = 0; b < c->size; b++) {
            int module = vertical ? c->dark[b][a] : c->dark[a][b];
            run = module == color ? run + 1 : 1;
            color = module;
            if (run == 5) penalty += 3;
            else if (run > 5) penalty += 1;
        }
    }
    return penalty;
}

static int compute_penalty(const struct qr_canvas *c) {
    int penalty = run_penalty(c, 0) + run_penalty(c, 1);
    int dark = 0;
    for (int y = 0; y < c->size; y++) {
        for (int x = 0; x < c->size; x++) {
            uint8_t module = c->dark[y][x];
            dark += module;
            if (x + 1 < c->size && y + 1 < c->size && module == c->dark[y][x + 1] &&
                module == c->dark[y + 1][x] && module == c->dark[y + 1][x + 1]) {
                penalty += 3;
            }
        }
    }
    int total = c->size * c->size;
    return penalty + abs(dark * 20 - total * 10) / total * 10;
}

// Splits data into blocks, adds error correction and interleaves the result.
static void build_codewords(const uint8_t *data, int version, enum qr_ecc ecc, uint8_t *out) {
    int blocks = k_block_count[ecc][version - 1];
    int ecc_len = k_ecc_per_block[ecc][version - 1];
    int raw = raw_codewords(version);
    int short_blocks = blocks - raw % blocks;
    int short_data = raw / blocks - ecc_len;

    uint8_t gen[32];
    rs_generator(ecc_len, gen);
    int offset = 0;
    for (int b = 0; b < blocks; b++) {
        int len = short_data + (b < short_blocks ? 0 : 1);
        uint8_t check[32];
        rs_remainder(data + offset, len, gen, ecc_len, check);
        for (int i = 0; i < len; i++) {
            int index = i < short_data ? i * blocks + b
                                       : short_data * blocks + (b - short_blocks);
            out[index] = data[offset + i];
        }
        int data_total = raw - ecc_len * blocks;
        for (int i = 0; i < ecc_len; i++) out[data_total + i * blocks + b] = check[i];
        offset += len;
    }
}

int qr_encode(const char *text, enum qr_ecc ecc, struct qr_code *out) {
    if (!text || !text[0] || !out || ecc > QR_ECC_H) return -1;

    size_t text_len = strlen(text);
    int version = 0;
    for (int v = 1; v <= QR_MAX_VERSION && !version; v++) {
        size_t header = v < 10 ? 2U : 3U; // mode plus an 8- or 16-bit length
        if (text_len + header <= (size_t)data_codewords(v, ecc)) version = v;
    }
    if (!version) return -1;

    uint8_t data[QR_MAX_CODEWORDS] = {0};
    int capacity = data_codewords(version, ecc) * 8;
    int bit_len = 0;
    append_bits(data, &bit_len, 0x4U, 4);
    append_bits(data, &bit_len, (unsigned int)text_len, version < 10 ? 8 : 16);
    for (size_t i = 0; i < text_len; i++) append_bits(data, &bit_len, (unsigned char)text[i], 8);
    append_bits(data, &bit_len, 0U, capacity - bit_len < 4 ? capacity - bit_len : 4);
    append_bits(data, &bit_len, 0U, (8 - bit_len % 8) % 8);
    for (uint8_t pad = 0xECU; bit_len < capacity; pad ^= 0xECU ^ 0x11U) append_bits(data, &bit_len, pad, 8);

    uint8_t codewords[QR_MAX_CODEWORDS] = {0};
    build_codewords(data, version, ecc, codewords);

    struct qr_canvas base;
    memset(&base, 0, sizeof(base));
    base.size = 17 + 4 * version;
    draw_function_patterns(&base, version, ecc);

    int bit = 0;
    int total_bits = raw_codewords(version) * 8;
    for (int right = base.size - 1; right >= 1; right -= 2) {
        if (right == 6) right = 5;
        for (int vert = 0; vert < base.size; vert++) {
            for (int j = 0; j < 2; j++) {
                int x = right - j;
                int y = ((right + 1) & 2) == 0 ? base.size - 1 - vert : vert;
                if (base.fixed[y][x] || bit >= total_bits) continue;
                base.dark[y][x] = (uint8_t)((codewords[bit >> 3] >> (7 - (bit & 7))) & 1);
                bit++;
            }
        }
    }

    int best = -1;
    for (int mask = 0; mask < 8; mask++) {
        struct qr_canvas candidate = base;
        for (int y = 0; y < base.size; y++) {
            for (int x = 0; x < base.size; x++) {
                if (!base.fixed[y][x] && mask_bit(mask, x, y)) candidate.dark[y][x] ^= 1U;
            }
        }
        draw_format(&candidate, ecc, mask);
        int penalty = compute_penalty(&candidate);
        if (best < 0 || penalty < best) {
            best = penalty;
            for (int y = 0; y < base.size; y++) {
                for (int x = 0; x < base.size; x++) {
                    out->modules[y][x] = !candidate.dark[y][x] ? QR_LIGHT
                                         : candidate.fixed[y][x] ? QR_DARK_PATTERN : QR_DARK;
                }
            }
        }
    }
    out->size = base.size;
    return 0;
}

static int parse_hex_color(const char *color, uint8_t rgb[3]) {
    if (!color || color[0] != '#' || strlen(color) != 7U ||
        strspn(color + 1, "0123456789abcdefABCDEF") != 6U) return -1;
    unsigned long value = strtoul(color + 1, NULL, 16);
    rgb[0] = (uint8_t)(value >> 16U);
    rgb[1] = (uint8_t)(value >> 8U);
    rgb[2] = (uint8_t)value;
    return 0;
}

static int dark_at(const struct qr_code *qr, int x, int y) {
    return x >= 0 && y >= 0 && x < qr->size && y < qr->size && qr->modules[y][x];
}

static int clamp_border(int border) {
    return border < 0 || border > 12 ? 4 : border;
}

char *qr_render_svg(const struct qr_code *qr, const struct qr_style *style) {
    uint8_t unused[3];
    const char *fg = parse_hex_color(style->fg, unused) == 0 ? style->fg : "#0f172a";
    const char *bg = parse_hex_color(style->bg, unused) == 0 ? style->bg : "#ffffff";
    int border = clamp_border(style->border);
    int view = qr->size + border * 2;

    struct strbuf svg = {0};
    strbuf_printf(&svg,
                  "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 %d %d\" "
                  "%srole=\"img\" aria-label=\"QR Code\">"
                  "<rect width=\"100%%\" height=\"100%%\" fill=\"%s\"/>"
                  "<path fill=\"%s\" d=\"",
                  view, view,
                  style->shape == QR_SHAPE_SQUARE ? "shape-rendering=\"crispEdges\" " : "", bg, fg);
    for (int y = 0; y < qr->size; y++) {
        for (int x = 0; x < qr->size; x++) {
            if (!qr->modules[y][x]) continue;
            int px = x + border;
            int py = y + border;
            // Finder, alignment, timing and format modules stay solid in every style:
            // decoders miss the symbol when these are broken into dots.
            if (style->shape == QR_SHAPE_DOTS && qr->modules[y][x] == QR_DARK) {
                strbuf_printf(&svg, "M%d.05,%d.5a.45.45 0 1 0 .9 0a.45.45 0 1 0-.9 0z", px, py);
            } else if (style->shape == QR_SHAPE_ROUNDED && qr->modules[y][x] == QR_DARK) {
                int up = dark_at(qr, x, y - 1), down = dark_at(qr, x, y + 1);
                int left = dark_at(qr, x - 1, y), right = dark_at(qr, x + 1, y);
                strbuf_printf(&svg, "M%d.5,%d", px, py);
                strbuf_puts(&svg, up || right ? "h.5v.5" : "a.5.5 0 0 1 .5.5");
                strbuf_puts(&svg, down || right ? "v.5h-.5" : "a.5.5 0 0 1-.5.5");
                strbuf_puts(&svg, down || left ? "h-.5v-.5" : "a.5.5 0 0 1-.5-.5");
                strbuf_puts(&svg, up || left ? "v-.5h.5z" : "a.5.5 0 0 1 .5-.5z");
            } else {
                strbuf_printf(&svg, "M%d,%dh1v1h-1z", px, py);
            }
        }
    }
    strbuf_puts(&svg, "\"/></svg>");
    return strbuf_take(&svg);
}

unsigned char *qr_render_png(const struct qr_code *qr, const struct qr_style *style,
                             int target_pixels, size_t *len_out) {
    uint8_t fg[3] = { 15, 23, 42 };
    uint8_t bg[3] = { 255, 255, 255 };
    (void)parse_hex_color(style->fg, fg);
    (void)parse_hex_color(style->bg, bg);
    int border = clamp_border(style->border);
    int view = qr->size + border * 2;
    int scale = target_pixels / view;
    if (scale < 1) scale = 1;
    if (scale > 40) scale = 40;

    struct png_image image;
    if (png_image_init(&image, view * scale, view * scale, bg) != 0) return NULL;
    for (int y = 0; y < qr->size; y++) {
        for (int x = 0; x < qr->size; x++) {
            if (!qr->modules[y][x]) continue;
            png_fill_rect(&image, (x + border) * scale, (y + border) * scale, scale, scale, fg);
        }
    }
    unsigned char *png = png_encode(&image, len_out);
    png_image_free(&image);
    return png;
}

char *qr_generate_svg_themed(const char *text, int border_modules,
                             const char *fg_hex, const char *bg_hex) {
    struct qr_code qr;
    if (qr_encode(text, QR_ECC_M, &qr) != 0) return NULL;
    struct qr_style style = { .border = border_modules, .fg = fg_hex, .bg = bg_hex };
    return qr_render_svg(&qr, &style);
}

char *qr_generate_svg(const char *text, int border_modules) {
    return qr_generate_svg_themed(text, border_modules, "#0f172a", "#ffffff");
}
