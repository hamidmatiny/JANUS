/* holdout: firmware signer helper (own SHA-512 + Keccak), aarch64, static, -O2, stripped. */
#include <stdint.h>
#include <stdio.h>
void sha512_block(uint64_t h[8], const uint64_t w[16]);
void keccakf(uint64_t s[25]);
int main(void)
{
    uint64_t h[8] = {1}, w[16] = {0}, s[25] = {0};
    sha512_block(h, w);
    keccakf(s);
    printf("%016llx %016llx\n", (unsigned long long)h[0], (unsigned long long)s[0]);
    return 0;
}
