/* holdout: legacy config signer (own SHA-1 inline constants + DES tables), static, -O0. */
#include <stdint.h>
#include <stdio.h>
void sha1_init(uint32_t h[5]);
void sha1_block(uint32_t h[5], const uint32_t in[16]);
uint8_t des_sbox(int box, int idx);
int main(void)
{
    uint32_t h[5], w[16] = {0};
    sha1_init(h);
    sha1_block(h, w);
    printf("%08x %u\n", (unsigned)h[0], des_sbox(1, 5));
    return 0;
}
