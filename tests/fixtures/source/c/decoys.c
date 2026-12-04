/* Decoy: mentions RSA_generate_key_ex(r, 1024, e, NULL) and EVP_md5() in a comment only. */
#include <stdio.h>
#include "myhash.h"

/* Project-local functions that share names with OpenSSL APIs (no OpenSSL include). */
static int MD5(const char *s) { return (int)s[0]; }
static int SHA256(int x) { return x; }

int main(void) {
    int aes_count = 3;
    const char *label = "AES-128-CBC with RSA-2048";
    printf("%s %d %d\n", label, MD5("x"), SHA256(aes_count));
    return 0;
}
