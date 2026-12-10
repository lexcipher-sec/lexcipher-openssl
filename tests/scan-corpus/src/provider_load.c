#include "common.h"
#include <openssl/provider.h>
/* Loads the default provider by itself, next to whatever the configuration loads. */
int main(void) { OSSL_PROVIDER *p = OSSL_PROVIDER_load(NULL, "default"); CHECK(p != NULL); OSSL_PROVIDER_unload(p); OK(); }
