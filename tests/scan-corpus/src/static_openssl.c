#include "common.h"
#include <openssl/crypto.h>
#include <openssl/evp.h>
/* Linked against libcrypto.a: carries its own OpenSSL, never loads the system one. */
int main(void) { unsigned char d[64]; unsigned int n;
  printf("%s\n", OpenSSL_version(OPENSSL_VERSION));
  CHECK(EVP_Digest(msg, sizeof msg, d, &n, EVP_md5(), NULL)); OK(); }
