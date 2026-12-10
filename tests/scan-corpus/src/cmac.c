#include "common.h"
#include <openssl/cmac.h>
#include <openssl/evp.h>
int main(void) { CMAC_CTX *c = CMAC_CTX_new(); unsigned char key[16] = {1}, d[16]; size_t n;
  CHECK(c && CMAC_Init(c, key, 16, EVP_aes_128_cbc(), NULL));
  CHECK(CMAC_Update(c, msg, sizeof msg)); CHECK(CMAC_Final(c, d, &n)); CMAC_CTX_free(c); OK(); }
