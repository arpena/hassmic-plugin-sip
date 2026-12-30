/* The test's G.722 for the phone system's side (test.py): `g722tool enc` takes 16 kHz s16le on stdin and writes G.722 bytes,
 * `g722tool dec` the other way.  The codec is src/g722.c, which tests/unit.c holds to ffmpeg's, byte for byte. */
#include "g722.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(int argc, char **argv)
{
    static uint8_t in[1 << 22], out[1 << 22];
    struct g722 g;
    size_t n = fread(in, 1, sizeof in, stdin);
    if (argc != 2 || (strcmp(argv[1], "enc") && strcmp(argv[1], "dec"))) { fprintf(stderr, "usage: g722tool enc|dec < in > out\n"); return 2; }
    g722_init(&g);
    if (!strcmp(argv[1], "enc")) { g722_encode(&g, (const int16_t *)in, n / 2 & ~(size_t)1, out); fwrite(out, 1, n / 4, stdout); }
    else { g722_decode(&g, in, n, (int16_t *)out); fwrite(out, 2, n * 2, stdout); }
    return 0;
}
