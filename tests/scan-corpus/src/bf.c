#include "common.h"
#include <openssl/blowfish.h>
int main(void) { BF_KEY k; unsigned char out[8];
  BF_set_key(&k, 16, msg); BF_ecb_encrypt(msg, out, &k, BF_ENCRYPT); OK(); }
