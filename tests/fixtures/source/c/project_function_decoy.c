/* Decoy: a project function's result passed as the algorithm is a run-time value, never an
 * algorithm name. These calls are crypto (they become unresolved review items), but they
 * must produce no finding. */
#include <openssl/evp.h>

static const char *choose_digest(const char *alg) { return alg[0] == 'R' ? "SHA256" : NULL; }

int sign_with(EVP_MD_CTX *c, EVP_PKEY *k, const char *alg)
{
    if (EVP_DigestSignInit_ex(c, NULL, choose_digest(alg), NULL, NULL, k, NULL) != 1) return 0;
    return EVP_get_digestbyname(choose_digest(alg)) != NULL;
}
