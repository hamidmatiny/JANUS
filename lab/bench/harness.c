/* JANUS lab benchmark harness (ADR-0016).
 * Usage: janus-bench <algorithm> <keygen|sign|verify|encaps|decaps> <warmup> <iterations>
 * Times every operation individually with CLOCK_MONOTONIC after untimed warm-up iterations
 * and prints raw nanosecond samples plus real output sizes as one JSON object.
 * Algorithms: ML-KEM-1024, ML-DSA-87, SLH-DSA-SHA2-256s, ECDSA-P384, RSA-3072. */
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/x509.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static const unsigned char MSG[32] = "JANUS lab benchmark message 32B";

static long long now_ns(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (long long)t.tv_sec * 1000000000LL + t.tv_nsec;
}

static void die(const char *what) {
    fprintf(stderr, "error: %s\n", what);
    ERR_print_errors_fp(stderr);
    exit(2);
}

static EVP_PKEY *keygen(const char *alg) {
    EVP_PKEY *k = NULL;
    if (strcmp(alg, "RSA-3072") == 0) k = EVP_PKEY_Q_keygen(NULL, NULL, "RSA", (size_t)3072);
    else if (strcmp(alg, "ECDSA-P384") == 0) k = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-384");
    else k = EVP_PKEY_Q_keygen(NULL, NULL, alg);
    if (k == NULL) die("keygen");
    return k;
}

static const char *digest_for(const char *alg) {
    if (strcmp(alg, "RSA-3072") == 0) return "SHA256";
    if (strcmp(alg, "ECDSA-P384") == 0) return "SHA384";
    return NULL; /* ML-DSA / SLH-DSA: pure, message signed directly, empty context */
}

static size_t sign(EVP_PKEY *k, const char *alg, unsigned char *sig, size_t cap) {
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    size_t len = cap;
    if (EVP_DigestSignInit_ex(c, NULL, digest_for(alg), NULL, NULL, k, NULL) != 1) die("sign init");
    if (EVP_DigestSign(c, sig, &len, MSG, sizeof MSG) != 1) die("sign");
    EVP_MD_CTX_free(c);
    return len;
}

static void verify(EVP_PKEY *k, const char *alg, const unsigned char *sig, size_t len) {
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    if (EVP_DigestVerifyInit_ex(c, NULL, digest_for(alg), NULL, NULL, k, NULL) != 1) die("verify init");
    if (EVP_DigestVerify(c, sig, len, MSG, sizeof MSG) != 1) die("verify: signature rejected");
    EVP_MD_CTX_free(c);
}

static void encaps(EVP_PKEY *k, unsigned char *ct, size_t *ctl, unsigned char *ss, size_t *ssl) {
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_pkey(NULL, k, NULL);
    if (c == NULL || EVP_PKEY_encapsulate_init(c, NULL) != 1) die("encaps init");
    if (EVP_PKEY_encapsulate(c, ct, ctl, ss, ssl) != 1) die("encaps");
    EVP_PKEY_CTX_free(c);
}

static void decaps(EVP_PKEY *k, const unsigned char *ct, size_t ctl, unsigned char *ss, size_t *ssl) {
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_pkey(NULL, k, NULL);
    if (c == NULL || EVP_PKEY_decapsulate_init(c, NULL) != 1) die("decaps init");
    if (EVP_PKEY_decapsulate(c, ss, ssl, ct, ctl) != 1) die("decaps");
    EVP_PKEY_CTX_free(c);
}

static long octets(EVP_PKEY *k, const char *param) {
    size_t len = 0;
    if (EVP_PKEY_get_octet_string_param(k, param, NULL, 0, &len) != 1) return -1;
    return (long)len;
}

int main(int argc, char **argv) {
    if (argc != 5) {
        fprintf(stderr, "usage: %s ALG OP WARMUP ITERATIONS\n", argv[0]);
        return 1;
    }
    const char *alg = argv[1], *op = argv[2];
    int warmup = atoi(argv[3]), iters = atoi(argv[4]);
    if (warmup < 0 || iters < 1 || iters > 1000000) die("bad counts");
    int is_kem = strcmp(alg, "ML-KEM-1024") == 0;
    static unsigned char buf[65536], ct[8192], ss[64], ss2[64];
    size_t ctl = sizeof ct, ssl = sizeof ss, sigl = 0;
    long long *ns = malloc(sizeof(long long) * (size_t)iters);
    if (ns == NULL) die("malloc");

    EVP_PKEY *k = keygen(alg);
    if (is_kem) encaps(k, ct, &ctl, ss, &ssl);
    else sigl = sign(k, alg, buf, sizeof buf);

    for (int i = -warmup; i < iters; i++) {
        long long t0 = now_ns();
        if (strcmp(op, "keygen") == 0) {
            EVP_PKEY *t = keygen(alg);
            EVP_PKEY_free(t);
        } else if (!is_kem && strcmp(op, "sign") == 0) {
            sign(k, alg, buf, sizeof buf);
        } else if (!is_kem && strcmp(op, "verify") == 0) {
            verify(k, alg, buf, sigl);
        } else if (is_kem && strcmp(op, "encaps") == 0) {
            size_t a = sizeof ct, b = sizeof ss;
            encaps(k, ct, &a, ss, &b);
        } else if (is_kem && strcmp(op, "decaps") == 0) {
            size_t b = sizeof ss2;
            decaps(k, ct, ctl, ss2, &b);
        } else {
            die("unknown operation for this algorithm");
        }
        long long dt = now_ns() - t0;
        if (i >= 0) ns[i] = dt;
    }

    int spki = i2d_PUBKEY(k, NULL);
    printf("{\"openssl\":\"%s\",\"algorithm\":\"%s\",\"operation\":\"%s\",", OpenSSL_version(OPENSSL_VERSION), alg, op);
    printf("\"warmup\":%d,\"iterations\":%d,\"sizes\":{\"public_key_spki\":%d,", warmup, iters, spki);
    printf("\"public_key_raw\":%ld,\"private_key_raw\":%ld,", octets(k, OSSL_PKEY_PARAM_PUB_KEY), octets(k, OSSL_PKEY_PARAM_PRIV_KEY));
    if (is_kem) printf("\"ciphertext\":%zu,\"shared_secret\":%zu},", ctl, ssl);
    else {
        /* ECDSA's DER signature length varies per signature; r||s is fixed at 2 x order bytes.
         * Every other algorithm here has a fixed-length raw signature. */
        int der = strcmp(alg, "ECDSA-P384") == 0;
        long raw = der ? 2L * ((EVP_PKEY_get_bits(k) + 7) / 8) : (long)sigl;
        printf("\"signature\":%zu,\"signature_raw\":%ld,\"signature_encoding\":\"%s\"},",
               sigl, raw, der ? "der" : "raw");
    }
    printf("\"ns\":[");
    for (int i = 0; i < iters; i++) printf("%s%lld", i ? "," : "", ns[i]);
    printf("]}\n");
    EVP_PKEY_free(k);
    free(ns);
    return 0;
}
