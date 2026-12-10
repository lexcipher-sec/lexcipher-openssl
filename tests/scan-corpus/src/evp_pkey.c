#include "common.h"
#include <openssl/evp.h>
/* RSA, EC, DH and DSA keys and an RSA signature, all through EVP_PKEY. */
int main(void) { EVP_PKEY *k; unsigned char sig[512]; size_t sl = sizeof sig;
  if ((k = EVP_PKEY_Q_keygen(NULL, NULL, "RSA", (size_t)3072)) != NULL) {
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    if (EVP_DigestSignInit_ex(c, NULL, "SHA256", NULL, NULL, k, NULL)) EVP_DigestSign(c, sig, &sl, msg, sizeof msg);
    EVP_MD_CTX_free(c); EVP_PKEY_free(k); }
  EVP_PKEY_free(EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256"));
  EVP_PKEY_CTX *pc = EVP_PKEY_CTX_new_from_name(NULL, "DH", NULL); EVP_PKEY_CTX_free(pc);
  pc = EVP_PKEY_CTX_new_from_name(NULL, "DSA", NULL); EVP_PKEY_CTX_free(pc); return 0; }
