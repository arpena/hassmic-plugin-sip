/* G.722 at 64 kbit/s (ITU-T G.722, mode 1): 16 kHz mono, two samples to a byte (g722.c).  RFC 3551 names it payload type 9 and
 * counts its RTP clock at 8000 Hz although the audio is sampled at 16000: 20 ms are 160 bytes and 160 clock ticks. */
#ifndef SIP_G722_H
#define SIP_G722_H
#include <stddef.h>
#include <stdint.h>

struct g722_band { int s, sp, sz, r[3], a[3], ap[3], p[3], d[7], b[7], bp[7], sg[7], nb, det; };
struct g722 { struct g722_band band[2]; int x[24]; };      /* one direction's state: the two sub-bands and the QMF's history */

void g722_init(struct g722 *g);
/* n 16 kHz samples (n even) -> n/2 bytes */
void g722_encode(struct g722 *g, const int16_t *pcm, size_t n, uint8_t *out);
/* n bytes -> 2n 16 kHz samples */
void g722_decode(struct g722 *g, const uint8_t *in, size_t n, int16_t *pcm);
#endif
