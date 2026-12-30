/* G.722 at 64 kbit/s, written for this plugin from ITU-T G.722's block diagrams and tables (the QMF, and in each sub-band
 * the adaptive quantiser with its logarithmic scale factor and the pole-zero predictor).  tests/unit.c holds its decoder to
 * the bytes of an independent decoder (ffmpeg's) on random codes and on speech, and its encoder to what that decoder makes
 * of it.  MIT, as the rest of the plugin. */
#include "g722.h"
#include <string.h>

static int sat(int v) { return v > 32767 ? 32767 : v < -32768 ? -32768 : v; }

static const int qmf[12] = { 3, -11, 12, 32, -210, 951, 3876, -805, 362, -156, 53, -11 };
static const int q6[32] = {
       0,   35,   72,  110,  150,  190,  233,  276,  323,  370,  422,  473,  530,  587,  650,  714,
     786,  858,  940, 1023, 1121, 1219, 1339, 1458, 1612, 1765, 1980, 2195, 2557, 2919,    0,    0 };
static const int iln[32] = {
     0, 63, 62, 31, 30, 29, 28, 27, 26, 25, 24, 23, 22, 21, 20, 19,
    18, 17, 16, 15, 14, 13, 12, 11, 10,  9,  8,  7,  6,  5,  4,  0 };
static const int ilp[32] = {
     0, 61, 60, 59, 58, 57, 56, 55, 54, 53, 52, 51, 50, 49, 48, 47,
    46, 45, 44, 43, 42, 41, 40, 39, 38, 37, 36, 35, 34, 33, 32,  0 };
static const int wl[8] = { -60, -30, 58, 172, 334, 538, 1198, 3042 };
static const int rl42[16] = { 0, 7, 6, 5, 4, 3, 2, 1, 7, 6, 5, 4, 3, 2, 1, 0 };
static const int ilb[32] = {
    2048, 2093, 2139, 2186, 2233, 2282, 2332, 2383, 2435, 2489, 2543, 2599, 2656, 2714, 2774, 2834,
    2896, 2960, 3025, 3091, 3158, 3228, 3298, 3371, 3444, 3520, 3597, 3676, 3756, 3838, 3922, 4008 };
static const int qm4[16] = {
         0, -20456, -12896, -8968, -6288, -4240, -2584, -1200,
     20456,  12896,   8968,  6288,  4240,  2584,  1200,     0 };
static const int qm2[4] = { -7408, -1616, 7408, 1616 };
static const int qm6[64] = {
     -136,   -136,   -136,   -136, -24808, -21904, -19008, -16704, -14984, -13512, -12280, -11192,
   -10232,  -9360,  -8576,  -7856,  -7192,  -6576,  -6000,  -5456,  -4944,  -4464,  -4008,  -3576,
    -3168,  -2776,  -2400,  -2032,  -1688,  -1360,  -1040,   -728,  24808,  21904,  19008,  16704,
    14984,  13512,  12280,  11192,  10232,   9360,   8576,   7856,   7192,   6576,   6000,   5456,
     4944,   4464,   4008,   3576,   3168,   2776,   2400,   2032,   1688,   1360,   1040,    728,
      432,    136,   -432,   -136 };
static const int ihn[3] = { 0, 1, 0 };
static const int ihp[3] = { 0, 3, 2 };
static const int wh[3] = { 0, -214, 798 };
static const int rh2[4] = { 2, 1, 2, 1 };

void g722_init(struct g722 *g)
{
    memset(g, 0, sizeof *g);
    g->band[0].det = 32;
    g->band[1].det = 8;
}

/* the predictor of one sub-band, advanced by the quantised difference d (the standard's block 4) */
static void block4(struct g722_band *b, int d)
{
    int wd1, wd2, wd3, i;

    b->d[0] = d;
    b->r[0] = sat(b->s + d);
    b->p[0] = sat(b->sz + d);

    for (i = 0; i < 3; i++) b->sg[i] = b->p[i] >> 15;
    wd1 = sat(b->a[1] << 2);
    wd2 = b->sg[0] == b->sg[1] ? -wd1 : wd1;
    if (wd2 > 32767) wd2 = 32767;
    wd3 = b->sg[0] == b->sg[2] ? 128 : -128;
    wd3 += wd2 >> 7;
    wd3 += (b->a[2] * 32512) >> 15;
    if (wd3 > 12288) wd3 = 12288; else if (wd3 < -12288) wd3 = -12288;
    b->ap[2] = wd3;

    b->sg[0] = b->p[0] >> 15;
    b->sg[1] = b->p[1] >> 15;
    wd1 = b->sg[0] == b->sg[1] ? 192 : -192;
    wd2 = (b->a[1] * 32640) >> 15;
    b->ap[1] = sat(wd1 + wd2);
    wd3 = sat(15360 - b->ap[2]);
    if (b->ap[1] > wd3) b->ap[1] = wd3; else if (b->ap[1] < -wd3) b->ap[1] = -wd3;

    wd1 = d == 0 ? 0 : 128;
    b->sg[0] = d >> 15;
    for (i = 1; i < 7; i++) {
        b->sg[i] = b->d[i] >> 15;
        wd2 = b->sg[i] == b->sg[0] ? wd1 : -wd1;
        wd3 = (b->b[i] * 32640) >> 15;
        b->bp[i] = sat(wd2 + wd3);
    }

    for (i = 6; i > 0; i--) { b->d[i] = b->d[i - 1]; b->b[i] = b->bp[i]; }
    for (i = 2; i > 0; i--) { b->r[i] = b->r[i - 1]; b->p[i] = b->p[i - 1]; b->a[i] = b->ap[i]; }

    wd1 = sat(b->r[1] + b->r[1]);
    wd1 = (b->a[1] * wd1) >> 15;
    wd2 = sat(b->r[2] + b->r[2]);
    wd2 = (b->a[2] * wd2) >> 15;
    b->sp = sat(wd1 + wd2);

    b->sz = 0;
    for (i = 6; i > 0; i--) {
        wd1 = sat(b->d[i] + b->d[i]);
        b->sz += (b->b[i] * wd1) >> 15;
    }
    b->sz = sat(b->sz);

    b->s = sat(b->sp + b->sz);
}

/* a sub-band's scale factor after its quantiser index: log scale (nb) and the linear one (det) from it */
static void scale(struct g722_band *b, int w, int max, int shift)
{
    int wd1 = (b->nb * 127) >> 7;
    int wd2, wd3;
    wd1 += w;
    if (wd1 < 0) wd1 = 0; else if (wd1 > max) wd1 = max;
    b->nb = wd1;
    wd1 = (b->nb >> 6) & 31;
    wd2 = shift - (b->nb >> 11);
    wd3 = wd2 < 0 ? ilb[wd1] << -wd2 : ilb[wd1] >> wd2;
    b->det = wd3 << 2;
}

void g722_encode(struct g722 *g, const int16_t *pcm, size_t n, uint8_t *out)
{
    for (size_t k = 0; k + 1 < n; k += 2) {
        int i, sumeven = 0, sumodd = 0, xlow, xhigh, el, wd, wd1, wd2, ilow, ihigh, mih, eh, dlow, dhigh;
        for (i = 0; i < 22; i++) g->x[i] = g->x[i + 2];
        g->x[22] = pcm[k];
        g->x[23] = pcm[k + 1];
        for (i = 0; i < 12; i++) {
            sumodd += g->x[2 * i] * qmf[i];
            sumeven += g->x[2 * i + 1] * qmf[11 - i];
        }
        xlow = (sumeven + sumodd) >> 14;
        xhigh = (sumeven - sumodd) >> 14;

        el = sat(xlow - g->band[0].s);
        wd = el >= 0 ? el : -(el + 1);
        for (i = 1; i < 30; i++) {
            wd1 = (q6[i] * g->band[0].det) >> 12;
            if (wd < wd1) break;
        }
        ilow = el < 0 ? iln[i] : ilp[i];
        wd2 = qm4[ilow >> 2];
        dlow = (g->band[0].det * wd2) >> 15;
        scale(&g->band[0], wl[rl42[ilow >> 2]], 18432, 8);
        block4(&g->band[0], dlow);

        eh = sat(xhigh - g->band[1].s);
        wd = eh >= 0 ? eh : -(eh + 1);
        wd1 = (564 * g->band[1].det) >> 12;
        mih = wd >= wd1 ? 2 : 1;
        ihigh = eh < 0 ? ihn[mih] : ihp[mih];
        dhigh = (g->band[1].det * qm2[ihigh]) >> 15;
        scale(&g->band[1], wh[rh2[ihigh]], 22528, 10);
        block4(&g->band[1], dhigh);

        out[k / 2] = (uint8_t)((ihigh << 6) | ilow);
    }
}

void g722_decode(struct g722 *g, const uint8_t *in, size_t n, int16_t *pcm)
{
    for (size_t k = 0; k < n; k++) {
        int code = in[k], wd1, wd2, rlow, rhigh, dlowt, dhigh, ihigh, i, xout1 = 0, xout2 = 0;

        wd1 = code & 0x3f;
        ihigh = (code >> 6) & 3;
        wd2 = qm6[wd1];
        wd1 >>= 2;

        wd2 = (g->band[0].det * wd2) >> 15;
        rlow = g->band[0].s + wd2;
        if (rlow > 16383) rlow = 16383; else if (rlow < -16384) rlow = -16384;

        dlowt = (g->band[0].det * qm4[wd1]) >> 15;
        scale(&g->band[0], wl[rl42[wd1]], 18432, 8);
        block4(&g->band[0], dlowt);

        dhigh = (g->band[1].det * qm2[ihigh]) >> 15;
        rhigh = dhigh + g->band[1].s;
        if (rhigh > 16383) rhigh = 16383; else if (rhigh < -16384) rhigh = -16384;
        scale(&g->band[1], wh[rh2[ihigh]], 22528, 10);
        block4(&g->band[1], dhigh);

        for (i = 0; i < 22; i++) g->x[i] = g->x[i + 2];
        g->x[22] = rlow + rhigh;
        g->x[23] = rlow - rhigh;
        for (i = 0; i < 12; i++) {
            xout2 += g->x[2 * i] * qmf[i];
            xout1 += g->x[2 * i + 1] * qmf[11 - i];
        }
        pcm[2 * k] = (int16_t)sat(xout1 >> 11);
        pcm[2 * k + 1] = (int16_t)sat(xout2 >> 11);
    }
}
