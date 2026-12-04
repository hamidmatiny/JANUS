/* dev: key vault helper, dynamically linked against OpenSSL libcrypto. */
#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <stdio.h>
#include <string.h>

static int seal(const unsigned char *key, const unsigned char *iv, const unsigned char *in,
                int inlen, unsigned char *out)
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int len = 0, total = 0;
    EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, key, iv);
    EVP_EncryptUpdate(ctx, out, &len, in, inlen);
    total = len;
    EVP_EncryptFinal_ex(ctx, out + total, &len);
    EVP_CIPHER_CTX_free(ctx);
    return total + len;
}

static void digest(const EVP_MD *md, const char *msg, unsigned char *out, unsigned int *n)
{
    EVP_Digest(msg, strlen(msg), out, n, md, NULL);
}

static EVP_PKEY *wrap_key(void)
{
    EVP_PKEY *pkey = NULL;
    EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
    EVP_PKEY_keygen_init(pctx);
    EVP_PKEY_CTX_set_rsa_keygen_bits(pctx, 3072);
    EVP_PKEY_keygen(pctx, &pkey);
    EVP_PKEY_CTX_free(pctx);
    return pkey;
}

int main(int argc, char **argv)
{
    unsigned char key[32] = {0}, iv[12] = {0}, out[256], md[64];
    unsigned int n = 0;
    const char *msg = argc > 1 ? argv[1] : "vault";
    int len = seal(key, iv, (const unsigned char *)msg, (int)strlen(msg), out);
    digest(EVP_sha256(), msg, md, &n);
    digest(EVP_md5(), msg, md, &n); /* legacy cache key */
    EVP_PKEY *k = wrap_key();
    printf("%d %u %p\n", len, n, (void *)k);
    EVP_PKEY_free(k);
    return 0;
}
