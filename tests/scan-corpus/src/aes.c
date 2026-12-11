#include "common.h"
#include <openssl/aes.h>
/* AES-128 single-block ECB: the policy's mode and key-size rules never see it. */
int main(void) { AES_KEY k; unsigned char key[16] = {1}, out[16];
  CHECK(AES_set_encrypt_key(key, 128, &k) == 0); AES_encrypt(msg, out, &k); OK(); }
