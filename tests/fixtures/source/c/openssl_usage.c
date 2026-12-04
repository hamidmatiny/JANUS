/* Fixture: planted OpenSSL usage. Each expected finding carries an `expect:` marker. */
#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <openssl/sha.h>
#include <openssl/ssl.h>

#define RSA_BITS 2048

void run(SSL_CTX *ctx, RSA *r, BIGNUM *e) {
    unsigned char key[32];
    const EVP_CIPHER *c = EVP_aes_128_cbc();   /* expect: aes:128 */
    const EVP_CIPHER *d = EVP_des_ede3_cbc();  /* expect: 3des */
    const EVP_MD *m = EVP_md5();               /* expect: md5 */
    RSA_generate_key_ex(r, RSA_BITS, e, NULL); /* expect: rsa:2048 */
    EVP_PKEY *pk = EVP_RSA_gen(1024);          /* expect: rsa:1024 */
    EVP_PKEY_CTX *k = EVP_PKEY_CTX_new_from_name(NULL, "ML-KEM-768", NULL); /* expect: ml-kem */
    EC_KEY *eck = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1); /* expect: ec:256 */
    AES_set_encrypt_key(key, 256, NULL);       /* expect: aes:256 */
    SHA1(key, sizeof(key), key);               /* expect: sha1 */
    SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768:X25519"); /* expect: x25519mlkem768, xdh */
    SSL_CTX_set_cipher_list(ctx, "ECDHE-RSA-AES128-GCM-SHA256:!aNULL"); /* expect: ecdh, rsa, aes:128 */
    const SSL_METHOD *meth = TLSv1_method();   /* expect: tls1.0 */
}
