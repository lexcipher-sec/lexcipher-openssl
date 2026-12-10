#include "common.h"
#include <openssl/rsa.h>
#include <openssl/bn.h>
#include <openssl/obj_mac.h>
/* RSA-1024, PKCS#1 v1.5 encryption: both refused by the policy through the provider. */
int main(void) { RSA *r = RSA_new(); BIGNUM *e = BN_new(); unsigned char h[32] = {0}, sig[512], ct[512]; unsigned int sl;
  CHECK(r && e && BN_set_word(e, RSA_F4)); CHECK(RSA_generate_key_ex(r, 1024, e, NULL));
  CHECK(RSA_sign(NID_sha256, h, sizeof h, sig, &sl, r));
  CHECK(RSA_public_encrypt(sizeof msg, msg, ct, r, RSA_PKCS1_PADDING) > 0); RSA_free(r); BN_free(e); OK(); }
