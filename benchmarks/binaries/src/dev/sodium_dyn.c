/* dev: message box tool, dynamically linked against libsodium. */
#include <sodium.h>
#include <stdio.h>
#include <string.h>

int main(void)
{
    unsigned char pk[crypto_box_PUBLICKEYBYTES], sk[crypto_box_SECRETKEYBYTES];
    unsigned char spk[crypto_sign_PUBLICKEYBYTES], ssk[crypto_sign_SECRETKEYBYTES];
    unsigned char nonce[crypto_box_NONCEBYTES] = {0}, c[64 + crypto_box_MACBYTES];
    unsigned char sig[crypto_sign_BYTES], h[32];
    const unsigned char m[] = "hello";
    if (sodium_init() < 0) return 1;
    crypto_box_keypair(pk, sk);
    if (crypto_box_easy(c, m, sizeof m, nonce, pk, sk) != 0) return 1;
    crypto_sign_keypair(spk, ssk);
    crypto_sign_detached(sig, NULL, m, sizeof m, ssk);
    crypto_generichash(h, sizeof h, m, sizeof m, NULL, 0); /* 32-byte (256-bit) output */
    printf("%02x%02x%02x\n", c[0], sig[0], h[0]);
    return 0;
}
