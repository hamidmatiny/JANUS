/* Fixture: planted Mbed TLS usage. */
#include "mbedtls/aes.h"
#include "mbedtls/ecp.h"
#include "mbedtls/md.h"
#include "mbedtls/rsa.h"

void run(mbedtls_aes_context *aes, mbedtls_rsa_context *rsa, mbedtls_ecp_group *grp,
         const unsigned char *k) {
    mbedtls_aes_setkey_enc(aes, k, 128);                    /* expect: aes:128 */
    mbedtls_rsa_gen_key(rsa, NULL, NULL, 3072, 65537);      /* expect: rsa:3072 */
    mbedtls_ecp_group_load(grp, MBEDTLS_ECP_DP_SECP384R1);  /* expect: ec:384 */
    mbedtls_md_info_from_type(MBEDTLS_MD_SHA1);             /* expect: sha1 */
}
