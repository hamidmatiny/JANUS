#include <string.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rsa.h>
#include <mbedtls/sha256.h>
#include <mbedtls/gcm.h>

#define DEVICE_RSA_BITS 2048

static const EVP_CIPHER *select_cipher(int legacy)
{
    return legacy ? EVP_des_ede3_cbc() : EVP_aes_256_gcm();
}

int port_encrypt(int legacy, const unsigned char *key, const unsigned char *iv,
                 const unsigned char *in, int inlen, unsigned char *out)
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int len = 0;
    EVP_EncryptInit_ex(ctx, select_cipher(legacy), NULL, key, iv);
    EVP_EncryptUpdate(ctx, out, &len, in, inlen);
    EVP_CIPHER_CTX_free(ctx);
    return len;
}

EVP_PKEY *port_keygen(int bits)
{
    EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
    EVP_PKEY *pkey = NULL;
    EVP_PKEY_keygen_init(pctx);
    EVP_PKEY_CTX_set_rsa_keygen_bits(pctx, bits);
    EVP_PKEY_keygen(pctx, &pkey);
    EVP_PKEY_CTX_free(pctx);
    return pkey;
}

EVP_PKEY *device_identity(void)
{
    return port_keygen(DEVICE_RSA_BITS);
}

void port_mac(const unsigned char *key, int keylen, const unsigned char *msg, size_t n,
              unsigned char *out, unsigned int *outlen)
{
    HMAC(EVP_sha1(), key, keylen, msg, n, out, outlen);
}

void port_digest(const unsigned char *msg, size_t n, unsigned char out[32])
{
    mbedtls_sha256(msg, n, out, 0);
}

int port_gcm_setkey(mbedtls_gcm_context *g, const unsigned char *key)
{
    return mbedtls_gcm_setkey(g, MBEDTLS_CIPHER_ID_AES, key, 128);
}
