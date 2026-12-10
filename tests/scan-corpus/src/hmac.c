#include "common.h"
#include <openssl/hmac.h>
/* An 8-byte key: below the policy's HMAC minimum, unseen on this path. */
int main(void) { HMAC_CTX *c = HMAC_CTX_new(); unsigned char d[64]; unsigned int n;
  CHECK(c && HMAC_Init_ex(c, "shortkey", 8, EVP_sha256(), NULL));
  CHECK(HMAC_Update(c, msg, sizeof msg)); CHECK(HMAC_Final(c, d, &n)); HMAC_CTX_free(c); OK(); }
