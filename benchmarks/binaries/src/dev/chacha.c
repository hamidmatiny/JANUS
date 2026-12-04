/* Own ChaCha20 block function (RFC 8439); sigma kept as a string constant. */
#include <stdint.h>
#include <string.h>
static const char sigma[16] = "expand 32-byte k";
#define RL(a,b) (((a)<<(b))|((a)>>(32-(b))))
#define QR(a,b,c,d) a+=b;d^=a;d=RL(d,16);c+=d;b^=c;b=RL(b,12);a+=b;d^=a;d=RL(d,8);c+=d;b^=c;b=RL(b,7)
void chacha20_block(const uint32_t key[8], uint32_t counter, const uint32_t nonce[3], uint32_t out[16]) {
    uint32_t x[16]; int i;
    memcpy(x, sigma, 16); memcpy(x+4, key, 32); x[12]=counter; memcpy(x+13, nonce, 12);
    memcpy(out, x, 64);
    for (i=0;i<10;i++){QR(x[0],x[4],x[8],x[12]);QR(x[1],x[5],x[9],x[13]);QR(x[2],x[6],x[10],x[14]);
        QR(x[3],x[7],x[11],x[15]);QR(x[0],x[5],x[10],x[15]);QR(x[1],x[6],x[11],x[12]);
        QR(x[2],x[7],x[8],x[13]);QR(x[3],x[4],x[9],x[14]);}
    for (i=0;i<16;i++) out[i]+=x[i];
}
