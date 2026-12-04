#include <openssl/evp.h>
#include <openssl/ssl.h>

#include <memory>

namespace gw {

constexpr int kDhBits = 1024;

using MdPtr = std::unique_ptr<EVP_MD, decltype(&EVP_MD_free)>;

MdPtr session_digest() {
    return MdPtr(EVP_MD_fetch(nullptr, "SHA2-256", nullptr), &EVP_MD_free);
}

EVP_PKEY* make_key(const char* algorithm) {
    return EVP_PKEY_Q_keygen(nullptr, nullptr, algorithm);
}

EVP_PKEY* identity_key() { return make_key("ED25519"); }

void configure(SSL_CTX* ctx) {
    SSL_CTX_set_min_proto_version(ctx, TLS1_VERSION);
    SSL_CTX_set_ciphersuites(ctx, "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256");
    SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768:P-384");
}

int dh_params(EVP_PKEY_CTX* pctx) {
    return EVP_PKEY_CTX_set_dh_paramgen_prime_len(pctx, kDhBits);
}

const EVP_CIPHER* bulk_cipher() { return EVP_aes_192_ctr(); }

}  // namespace gw
