/* holdout: TLS gateway shim, OpenSSL libssl + libcrypto, dynamic, -O0. */
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/ssl.h>
#include <stdio.h>

int main(void)
{
    unsigned char key[24] = {0}, iv[8] = {0}, mac[EVP_MAX_MD_SIZE], out[64];
    unsigned int maclen = 0;
    int outlen = 0;
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
    HMAC(EVP_sha1(), key, sizeof key, (const unsigned char *)"x", 1, mac, &maclen);
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    EVP_EncryptInit_ex(c, EVP_des_ede3_cbc(), NULL, key, iv);
    EVP_EncryptUpdate(c, out, &outlen, key, 8);
    EVP_CIPHER_CTX_free(c);
    const EVP_CIPHER *aead = EVP_chacha20_poly1305();
    printf("%u %d %d\n", maclen, outlen, EVP_CIPHER_get_key_length(aead));
    SSL_CTX_free(ctx);
    return 0;
}
