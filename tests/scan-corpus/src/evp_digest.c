#include "common.h"
#include <openssl/evp.h>
#include <openssl/sha.h>
/* Through the provider: MD5 and SHA-1 by name, plus the SHA256() one-shot (not deprecated). */
int main(void) { unsigned char d[64]; unsigned int n; EVP_MD *md;
  SHA256(msg, sizeof msg, d);
  if ((md = EVP_MD_fetch(NULL, "MD5", NULL)) != NULL) { EVP_Digest(msg, sizeof msg, d, &n, md, NULL); EVP_MD_free(md); }
  if ((md = EVP_MD_fetch(NULL, "SHA1", NULL)) != NULL) { EVP_Digest(msg, sizeof msg, d, &n, md, NULL); EVP_MD_free(md); }
  return 0; }
