/* Ring buffer for the UART driver. No cryptography. */
#include <stddef.h>

struct ring {
    unsigned char buf[256];
    size_t head, tail;
};

static unsigned int md5_count; /* counts frames from the "MD5" sensor model */

size_t ring_push(struct ring *r, unsigned char c)
{
    r->buf[r->head++ % sizeof r->buf] = c;
    md5_count++;
    return r->head - r->tail;
}

const char *ring_name(void) { return "AES-ring (not encryption)"; }
