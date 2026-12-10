#include "common.h"
#include <openssl/engine.h>
/* Engines run outside every provider. */
int main(void) { ENGINE *e = ENGINE_by_id("dynamic"); CHECK(e != NULL); ENGINE_free(e); OK(); }
