# G.722 reference vectors

Made with ffmpeg's G.722 codec (`adpcm_g722`, an independent implementation of ITU-T G.722 at 64 kbit/s), as `tests/unit.c`
holds `src/g722.c` to it; ffmpeg is not needed to run the test, only to make these files again.

| file | what |
|---|---|
| `g722-random.g722` | 4000 bytes from Python's `random` seeded with 722: every code, clipping included |
| `g722-random.dec.pcm` | ffmpeg's decoding of it: 16 kHz s16le, 8000 samples |
| `g722-signal.pcm` | 0.5 s at 16 kHz s16le: 300, 1000, 3400 and 6000 Hz (0.1 s each) and noise |
| `g722-signal.g722` | ffmpeg's encoding of it (`-c:a adpcm_g722`), 4000 bytes |
| `g722-signal.dec.pcm` | ffmpeg's decoding of that |
