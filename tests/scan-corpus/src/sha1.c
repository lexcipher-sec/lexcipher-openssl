#include "common.h"
#include <openssl/sha.h>
int main(void) { SHA_CTX c; unsigned char d[20];
  CHECK(SHA1_Init(&c)); CHECK(SHA1_Update(&c, msg, sizeof msg)); CHECK(SHA1_Final(d, &c)); OK(); }
