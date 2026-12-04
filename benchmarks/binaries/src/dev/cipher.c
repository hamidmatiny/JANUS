/* dev: record cipher tool (own AES-128 + ChaCha20), built static. */
#include <stdint.h>
#include <stdio.h>
void aes128_encrypt(const uint8_t key[16], uint8_t s[16]);
uint8_t aes_inv_sub(uint8_t x);
void chacha20_block(const uint32_t key[8], uint32_t counter, const uint32_t nonce[3], uint32_t out[16]);
int main(void)
{
    uint8_t k[16] = {0}, blk[16] = {1};
    uint32_t ck[8] = {0}, n[3] = {0}, o[16];
    aes128_encrypt(k, blk);
    chacha20_block(ck, 1, n, o);
    printf("%02x %02x %08x\n", blk[0], aes_inv_sub(blk[1]), (unsigned)o[0]);
    return 0;
}
