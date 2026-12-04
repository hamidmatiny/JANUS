/* dev: file hasher (own SHA-256 + MD5), built static. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
void sha256(const uint8_t *m, size_t n, uint8_t out[32]);
void md5_block(uint32_t h[4], const uint8_t p[64]);
int main(int argc, char **argv)
{
    uint8_t d[32], blk[64] = {0};
    uint32_t h[4] = {1, 2, 3, 4};
    const char *s = argc > 1 ? argv[1] : "abc";
    sha256((const uint8_t *)s, strlen(s), d);
    md5_block(h, blk);
    printf("%02x%02x %08x\n", d[0], d[1], (unsigned)h[0]);
    return 0;
}
