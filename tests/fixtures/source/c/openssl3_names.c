/* Fixture: OpenSSL 3 name-string APIs. Each expected finding carries an `expect:` marker. */
#include <openssl/evp.h>
#include <openssl/core_names.h>
#include <openssl/decoder.h>

void names(OSSL_LIB_CTX *lc, EVP_MD_CTX *mctx, EVP_PKEY *pkey, EVP_PKEY_CTX *pctx,
           const unsigned char *raw, const unsigned char **der, long len)
{
    OSSL_PARAM params[6], *p = params;
    EVP_PKEY *xk = EVP_PKEY_new_raw_private_key_ex(lc, "X25519", NULL, raw, 32); /* expect: xdh */
    EVP_PKEY *ek = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED448, NULL, raw, 57); /* expect: eddsa */
    EVP_PKEY *rk = d2i_PrivateKey_ex(EVP_PKEY_RSA, NULL, der, len, lc, NULL); /* expect: rsa */
    OSSL_DECODER_CTX *dc = OSSL_DECODER_CTX_new_for_pkey(&pkey, "DER", NULL, "EC", 0, lc, NULL); /* expect: ec */
    EVP_ASYM_CIPHER *kdf = EVP_ASYM_CIPHER_fetch(lc, "RSA", NULL); /* expect: rsa */
    EVP_MAC *mac = EVP_MAC_fetch(lc, "HMAC", NULL); /* HMAC: algorithm comes from the digest param */
    EVP_DigestSignInit_ex(mctx, NULL, "SHA384", lc, NULL, pkey, NULL); /* expect: sha384 */
    EVP_DigestVerifyInit_ex(mctx, NULL, "SHA3-256", lc, NULL, pkey, NULL); /* expect: sha3-256 */
    EVP_PKEY_CTX_set_group_name(pctx, "P-384"); /* expect: ecdh:384 */
    *p++ = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, "SHA256", 0); /* expect: sha256 */
    *p++ = OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, "SHA1", 0); /* expect: sha1 */
    *p++ = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, "secp521r1", 0); /* expect: ecdh:521 */
    *p++ = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_MODE, "EXTRACT_ONLY", 0); /* not an algorithm key */
    *p = OSSL_PARAM_construct_end();
    (void)xk; (void)ek; (void)rk; (void)dc; (void)kdf; (void)mac;
}
