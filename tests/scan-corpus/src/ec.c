#include "common.h"
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/obj_mac.h>
/* secp256k1 is not on the policy's curve list (P-256 where the library lacks it). */
int main(void) { EC_KEY *k = EC_KEY_new_by_curve_name(NID_secp256k1); unsigned char h[32] = {0}; ECDSA_SIG *s;
  if (!k) k = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
  CHECK(k && EC_KEY_generate_key(k)); CHECK((s = ECDSA_do_sign(h, sizeof h, k)) != NULL);
  ECDSA_SIG_free(s); EC_KEY_free(k); OK(); }
