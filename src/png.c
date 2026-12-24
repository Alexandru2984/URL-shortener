#include "png.h"
#include "glyphs.h"
#include <stdlib.h>
#include <string.h>
#include <zlib.h>

int png_image_init(struct png_image *image, int width, int height, const uint8_t background[3]) {
    memset(image, 0, sizeof(*image));
    if (width < 1 || height < 1 || width > 4096 || height > 4096) return -1;
    image->rgb = malloc((size_t)width * (size_t)height * 3U);
    if (!image->rgb) return -1;
    image->width = width;
    image->height = height;
    png_fill_rect(image, 0, 0, width, height, background);
    return 0;
}

void png_image_free(struct png_image *image) {
    free(image->rgb);
    image->rgb = NULL;
}

static uint8_t *pixel_at(const struct png_image *image, int x, int y) {
    return image->rgb + ((size_t)y * (size_t)image->width + (size_t)x) * 3U;
}

void png_fill_rect(const struct png_image *image, int x, int y, int w, int h, const uint8_t color[3]) {
    int x_end = x + w > image->width ? image->width : x + w;
    int y_end = y + h > image->height ? image->height : y + h;
    for (int py = y < 0 ? 0 : y; py < y_end; py++) {
        for (int px = x < 0 ? 0 : x; px < x_end; px++) memcpy(pixel_at(image, px, py), color, 3U);
    }
}

void png_fill_circle(const struct png_image *image, int cx, int cy, int radius, const uint8_t color[3]) {
    for (int dy = -radius; dy <= radius; dy++) {
        for (int dx = -radius; dx <= radius; dx++) {
            int x = cx + dx;
            int y = cy + dy;
            if (dx * dx + dy * dy <= radius * radius && x >= 0 && y >= 0 &&
                x < image->width && y < image->height) memcpy(pixel_at(image, x, y), color, 3U);
        }
    }
}

static uint32_t next_codepoint(const char **text) {
    const unsigned char *p = (const unsigned char *)*text;
    uint32_t code = p[0];
    size_t len = 1;
    if (p[0] >= 0xf0U) { code = p[0] & 0x07U; len = 4; }
    else if (p[0] >= 0xe0U) { code = p[0] & 0x0fU; len = 3; }
    else if (p[0] >= 0xc0U) { code = p[0] & 0x1fU; len = 2; }
    for (size_t i = 1; i < len; i++) {
        if ((p[i] & 0xc0U) != 0x80U) {
            *text += i;
            return '?';
        }
        code = (code << 6U) | (p[i] & 0x3fU);
    }
    *text += len;
    return code;
}

static const struct glyph *find_glyph(uint32_t code) {
    const struct glyph *fallback = &k_glyphs[0];
    for (size_t i = 0; i < GLYPH_COUNT; i++) {
        if (k_glyphs[i].codepoint == code) return &k_glyphs[i];
        if (k_glyphs[i].codepoint == '?') fallback = &k_glyphs[i];
    }
    return fallback;
}

static int scaled(int value, int pixel_height) {
    return (value * pixel_height + GLYPH_HEIGHT / 2) / GLYPH_HEIGHT;
}

int png_text_width(const char *text, int pixel_height) {
    int width = 0;
    while (*text) width += scaled(find_glyph(next_codepoint(&text))->advance, pixel_height);
    return width;
}

// Coverage 0..15 at a source position of the pre-rendered glyph.
static int coverage_at(const struct glyph *g, int x, int y) {
    if (x < 0 || y < 0 || x >= g->width || y >= GLYPH_HEIGHT) return 0;
    size_t index = (size_t)y * (size_t)g->width + (size_t)x;
    uint8_t pair = k_glyph_bits[g->offset + index / 2U];
    return index % 2U ? pair & 0x0fU : pair >> 4U;
}

static void draw_glyph(const struct png_image *image, const struct glyph *g, int x, int y,
                       int pixel_height, const uint8_t color[3]) {
    int out_w = scaled(g->width, pixel_height) + 1;
    int origin = x + scaled(g->left, pixel_height);
    for (int py = 0; py < pixel_height; py++) {
        for (int px = 0; px < out_w; px++) {
            int tx = origin + px;
            int ty = y + py;
            if (tx < 0 || ty < 0 || tx >= image->width || ty >= image->height) continue;
            // Box filter over the source pixels covered by this output pixel.
            int x0 = px * GLYPH_HEIGHT / pixel_height;
            int x1 = (px + 1) * GLYPH_HEIGHT / pixel_height;
            int y0 = py * GLYPH_HEIGHT / pixel_height;
            int y1 = (py + 1) * GLYPH_HEIGHT / pixel_height;
            if (x1 <= x0) x1 = x0 + 1;
            if (y1 <= y0) y1 = y0 + 1;
            int sum = 0;
            for (int sy = y0; sy < y1; sy++) {
                for (int sx = x0; sx < x1; sx++) sum += coverage_at(g, sx, sy);
            }
            int full = (x1 - x0) * (y1 - y0) * 15;
            if (sum == 0) continue;
            uint8_t *pixel = pixel_at(image, tx, ty);
            for (int c = 0; c < 3; c++) {
                pixel[c] = (uint8_t)((pixel[c] * (full - sum) + color[c] * sum) / full);
            }
        }
    }
}

int png_draw_text(const struct png_image *image, int x, int y, int pixel_height, int max_width,
                  const char *text, const uint8_t color[3]) {
    int limit = x + max_width;
    int fits = png_text_width(text, pixel_height) <= max_width;
    const struct glyph *ellipsis = find_glyph(0x2026U);
    int reserve = fits ? 0 : scaled(ellipsis->advance, pixel_height);
    while (*text) {
        const struct glyph *g = find_glyph(next_codepoint(&text));
        int advance = scaled(g->advance, pixel_height);
        if (x + advance + reserve > limit) break;
        draw_glyph(image, g, x, y, pixel_height, color);
        x += advance;
    }
    if (!fits) {
        draw_glyph(image, ellipsis, x, y, pixel_height, color);
        x += reserve;
    }
    return x;
}

static void put_u32(uint8_t *out, uint32_t value) {
    out[0] = (uint8_t)(value >> 24U);
    out[1] = (uint8_t)(value >> 16U);
    out[2] = (uint8_t)(value >> 8U);
    out[3] = (uint8_t)value;
}

static size_t put_chunk(uint8_t *out, const char *type, const uint8_t *data, size_t len) {
    put_u32(out, (uint32_t)len);
    memcpy(out + 4, type, 4U);
    if (len) memmove(out + 8, data, len);
    put_u32(out + 8 + len, (uint32_t)crc32(0L, out + 4, (uInt)(len + 4U)));
    return len + 12U;
}

unsigned char *png_encode(const struct png_image *image, size_t *len_out) {
    size_t stride = (size_t)image->width * 3U;
    size_t raw_len = (stride + 1U) * (size_t)image->height;
    uint8_t *raw = malloc(raw_len);
    if (!raw) return NULL;
    for (int y = 0; y < image->height; y++) {
        const uint8_t *row = image->rgb + (size_t)y * stride;
        uint8_t *out = raw + (size_t)y * (stride + 1U);
        // Filter "up" turns the large flat areas of these images into runs of zeros.
        out[0] = y == 0 ? 0U : 2U;
        if (y == 0) {
            memcpy(out + 1, row, stride);
            continue;
        }
        const uint8_t *above = row - stride;
        for (size_t i = 0; i < stride; i++) out[i + 1U] = (uint8_t)(row[i] - above[i]);
    }

    uLongf packed_len = compressBound((uLong)raw_len);
    uint8_t *packed = malloc(packed_len);
    uint8_t *png = NULL;
    if (packed && compress2(packed, &packed_len, raw, (uLong)raw_len, 6) == Z_OK) {
        png = malloc(packed_len + 64U);
    }
    if (png) {
        static const uint8_t signature[8] = { 0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n' };
        uint8_t header[13] = {0};
        put_u32(header, (uint32_t)image->width);
        put_u32(header + 4, (uint32_t)image->height);
        header[8] = 8U; // bit depth
        header[9] = 2U; // truecolor
        memcpy(png, signature, sizeof(signature));
        size_t pos = sizeof(signature);
        pos += put_chunk(png + pos, "IHDR", header, sizeof(header));
        pos += put_chunk(png + pos, "IDAT", packed, packed_len);
        pos += put_chunk(png + pos, "IEND", NULL, 0);
        *len_out = pos;
    }
    free(packed);
    free(raw);
    return png;
}
