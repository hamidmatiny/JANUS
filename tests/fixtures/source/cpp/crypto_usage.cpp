// Fixture: planted OpenSSL usage from C++.
#include <openssl/evp.h>
#include <string>

namespace app {
std::string digest(const std::string &in) {
    const EVP_MD *md = ::EVP_sha256();                             // expect: sha256
    EVP_MD *fetched = EVP_MD_fetch(nullptr, "SHA2-512", nullptr);  // expect: sha512
    const EVP_CIPHER *cipher = EVP_chacha20_poly1305();            // expect: chacha20-poly1305
    return in;
}
}  // namespace app
