#include "common.h"
#include <openssl/evp.h>
int main(void) { unsigned char key[32] = {1}, iv[16] = {0}, out[64]; int n; EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
  const char *names[] = {"AES-128-CBC", "DES-EDE3-CBC", "RC4", "BF-CBC"};
  for (int i = 0; i < 4; i++) { EVP_CIPHER *ci = EVP_CIPHER_fetch(NULL, names[i], NULL);
    if (ci && EVP_EncryptInit_ex2(c, ci, key, iv, NULL)) EVP_EncryptUpdate(c, out, &n, msg, 16);
    EVP_CIPHER_free(ci); }
  EVP_CIPHER_CTX_free(c); return 0; }
