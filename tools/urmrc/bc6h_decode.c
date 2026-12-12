/* Host-side BC6H UF16 -> Unity RGBAHalf. bcdec supplies the original RGB half bits. */
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define BCDEC_STATIC
#define BCDEC_IMPLEMENTATION
#include "bcdec.h"

__declspec(dllexport) void decode_bc6h_rgba_half(const uint8_t *src, uint16_t *dst,
                                               unsigned width, unsigned height)
{
    for (unsigned y = 0; y < height; y += 4) {
        for (unsigned x = 0; x < width; x += 4) {
            uint64_t compressed[2];
            uint16_t rgb[4][4][3];
            memcpy(compressed, src, sizeof(compressed));
            src += sizeof(compressed);
            bcdec_bc6h_half(compressed, rgb, 4 * 3, 0);
            for (unsigned row = 0; row < 4 && y + row < height; ++row) {
                for (unsigned col = 0; col < 4 && x + col < width; ++col) {
                    uint16_t *pixel = dst + ((size_t)(y + row) * width + x + col) * 4;
                    memcpy(pixel, rgb[row][col], sizeof(rgb[row][col]));
                    pixel[3] = 0x3c00; /* half(1), since BC6H has no alpha */
                }
            }
        }
    }
}
