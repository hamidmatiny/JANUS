/* Fixture: planted wolfCrypt usage. */
#include <wolfssl/options.h>
#include <wolfssl/wolfcrypt/aes.h>
#include <wolfssl/wolfcrypt/rsa.h>
#include <wolfssl/wolfcrypt/sha256.h>

void run(RsaKey *key, Aes *aes, WC_RNG *rng, wc_Sha256 *sha, const byte *k) {
    wc_MakeRsaKey(key, 2048, 65537, rng);            /* expect: rsa:2048 */
    wc_AesSetKey(aes, k, 16, NULL, AES_ENCRYPTION);  /* expect: aes:128 */
    wc_InitSha256(sha);                              /* expect: sha256 */
}
