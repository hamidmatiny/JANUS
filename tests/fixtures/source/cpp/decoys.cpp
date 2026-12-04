// Decoy: EVP_aes_128_cbc() and RSA are mentioned only in comments.
#include <iostream>
#include <string>

namespace mine {
int EVP_md5() { return 5; }
}  // namespace mine

int main() {
    std::string rsa = "RSA-2048";
    int aes_count = mine::EVP_md5();
    std::cout << rsa << aes_count << std::endl;
    return 0;
}
