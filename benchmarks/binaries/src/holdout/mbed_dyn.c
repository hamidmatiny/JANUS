/* holdout: sensor uplink, Mbed TLS 2.x libmbedcrypto, dynamic, -O2, stripped. */
#include <mbedtls/aes.h>
#include <mbedtls/md5.h>
#include <mbedtls/sha256.h>
#include <stdio.h>

int main(void)
{
    unsigned char key[16] = {0}, in[16] = {0}, out[16], h[32], m[16];
    mbedtls_aes_context aes;
    mbedtls_aes_init(&aes);
    mbedtls_aes_setkey_enc(&aes, key, 128);
    mbedtls_aes_crypt_ecb(&aes, MBEDTLS_AES_ENCRYPT, in, out);
    mbedtls_aes_free(&aes);
    mbedtls_sha256_ret(in, sizeof in, h, 0);
    mbedtls_md5_ret(in, sizeof in, m);
    printf("%02x%02x%02x\n", out[0], h[0], m[0]);
    return 0;
}
