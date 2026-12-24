#ifndef PNG_H
#define PNG_H

#include <stddef.h>
#include <stdint.h>

struct png_image {
    int width;
    int height;
    uint8_t *rgb;
};

int png_image_init(struct png_image *image, int width, int height, const uint8_t background[3]);
void png_image_free(struct png_image *image);
void png_fill_rect(const struct png_image *image, int x, int y, int w, int h, const uint8_t color[3]);
void png_fill_circle(const struct png_image *image, int cx, int cy, int radius, const uint8_t color[3]);

// Draws UTF-8 text with its baseline box starting at (x, y). Text that would pass
// max_width is cut with an ellipsis. Returns the x position after the last glyph.
int png_draw_text(const struct png_image *image, int x, int y, int pixel_height, int max_width,
                  const char *text, const uint8_t color[3]);
int png_text_width(const char *text, int pixel_height);

// Encodes an 8-bit RGB PNG. The caller frees the result.
unsigned char *png_encode(const struct png_image *image, size_t *len_out);

#endif
