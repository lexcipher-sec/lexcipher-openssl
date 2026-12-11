#include "common.h"
#include <openssl/rc4.h>
int main(void) { RC4_KEY k; unsigned char out[sizeof msg];
  RC4_set_key(&k, 16, msg); RC4(&k, sizeof msg, msg, out); OK(); }
