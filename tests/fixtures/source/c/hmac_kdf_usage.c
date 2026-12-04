/* Fixture: hash algorithms used inside HMAC / KDF calls take the mac / kdf usage. */
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <mbedtls/md.h>
#include <mbedtls/hkdf.h>

void macs(const unsigned char *k, int kl, const unsigned char *m, size_t n,
          unsigned char *out, unsigned int *ol)
{
    HMAC(EVP_sha1(), k, kl, m, n, out, ol); /* expect: sha1 */
    HMAC(EVP_sha256(), k, kl, m, n, out, ol); /* expect: sha256 */
    HMAC_Init_ex(NULL, k, kl, EVP_sha512(), NULL); /* expect: sha512 */
    mbedtls_md_hmac(mbedtls_md_info_from_type(MBEDTLS_MD_SHA1), k, kl, m, n, out); /* expect: sha1 */
}

int kdfs(const char *pw, const unsigned char *salt, unsigned char *out)
{
    mbedtls_hkdf(mbedtls_md_info_from_type(MBEDTLS_MD_SHA384), salt, 16, out, 32, NULL, 0, out, 32); /* expect: sha384 */
    return PKCS5_PBKDF2_HMAC(pw, -1, salt, 16, 100000, EVP_sha1(), 32, out); /* expect: sha1 */
}

void plain(const unsigned char *m, size_t n, unsigned char *out)
{
    EVP_Digest(m, n, out, NULL, EVP_sha1(), NULL); /* expect: sha1 */
}
