#include "common.h"
#include <openssl/dsa.h>
int main(void) { DSA *d = DSA_new(); unsigned char h[32] = {0}, sig[256]; unsigned int sl;
  CHECK(d && DSA_generate_parameters_ex(d, 1024, NULL, 0, NULL, NULL, NULL)); CHECK(DSA_generate_key(d));
  CHECK(DSA_sign(0, h, sizeof h, sig, &sl, d)); DSA_free(d); OK(); }
