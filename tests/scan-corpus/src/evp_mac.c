#include "common.h"
#include <openssl/evp.h>
#include <openssl/params.h>
int main(void) { unsigned char d[64]; size_t n;
  EVP_MAC *m = EVP_MAC_fetch(NULL, "HMAC", NULL); EVP_MAC_CTX *c = m ? EVP_MAC_CTX_new(m) : NULL;
  OSSL_PARAM p[] = {OSSL_PARAM_utf8_string("digest", "SHA256", 0), OSSL_PARAM_END};
  if (c && EVP_MAC_init(c, (const unsigned char *)"0123456789abcdef0123456789abcdef", 32, p)) {
    EVP_MAC_update(c, msg, sizeof msg); EVP_MAC_final(c, d, &n, sizeof d); }
  EVP_MAC_CTX_free(c); EVP_MAC_free(m);
  m = EVP_MAC_fetch(NULL, "CMAC", NULL); EVP_MAC_free(m); return 0; }
