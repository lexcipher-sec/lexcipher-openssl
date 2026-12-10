#include "common.h"
#include <openssl/dh.h>
int main(void) { DH *a = DH_get_2048_256(), *b = DH_get_2048_256(); unsigned char s[512];
  CHECK(a && b && DH_generate_key(a) && DH_generate_key(b));
  CHECK(DH_compute_key(s, DH_get0_pub_key(b), a) > 0); DH_free(a); DH_free(b); OK(); }
