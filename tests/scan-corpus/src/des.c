#include "common.h"
#include <openssl/des.h>
int main(void) { DES_cblock key = {1, 2, 3, 4, 5, 6, 7, 8}, out; DES_key_schedule ks;
  DES_set_key_unchecked(&key, &ks); DES_ecb_encrypt((const_DES_cblock *)msg, &out, &ks, DES_ENCRYPT); OK(); }
