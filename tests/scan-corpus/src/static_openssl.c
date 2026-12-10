#include "common.h"
#include <openssl/crypto.h>
#include <openssl/md5.h>
/* Linked against libcrypto.a: carries its own OpenSSL, never loads the system one.
 * MD5_Init runs inside that copy, so no provider (and no import) is involved. */
int main(void) { MD5_CTX c; unsigned char d[16];
  printf("%s\n", OpenSSL_version(OPENSSL_VERSION));
  CHECK(MD5_Init(&c)); CHECK(MD5_Update(&c, msg, sizeof msg)); CHECK(MD5_Final(d, &c)); OK(); }
