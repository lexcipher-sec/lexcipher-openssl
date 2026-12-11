#include "common.h"
#include <openssl/md5.h>
int main(void) { MD5_CTX c; unsigned char d[16];
  CHECK(MD5_Init(&c)); CHECK(MD5_Update(&c, msg, sizeof msg)); CHECK(MD5_Final(d, &c)); OK(); }
