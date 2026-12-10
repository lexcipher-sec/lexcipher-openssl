#include "common.h"
#include <openssl/md5.h>
/* A shared library with a legacy call: the finding belongs to the .so, not to its users. */
int md5lib_digest(unsigned char out[16]) { MD5_CTX c;
  return MD5_Init(&c) && MD5_Update(&c, msg, sizeof msg) && MD5_Final(out, &c); }
