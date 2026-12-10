#include "common.h"
#include <openssl/md4.h>
int main(void) { MD4_CTX c; unsigned char d[16];
  CHECK(MD4_Init(&c)); CHECK(MD4_Update(&c, msg, sizeof msg)); CHECK(MD4_Final(d, &c)); OK(); }
