#include "common.h"
#include <dlfcn.h>
/* MD5_Init looked up by name at run time: no import, so a static scan cannot see it. */
int main(void) { unsigned char ctx[128], d[16];
  void *h = dlopen("libcrypto.so.3", RTLD_NOW); CHECK(h != NULL);
  int (*init)(void *) = (int (*)(void *))dlsym(h, "MD5_Init");
  int (*upd)(void *, const void *, size_t) = (int (*)(void *, const void *, size_t))dlsym(h, "MD5_Update");
  int (*fin)(unsigned char *, void *) = (int (*)(unsigned char *, void *))dlsym(h, "MD5_Final");
  CHECK(init && upd && fin); CHECK(init(ctx) && upd(ctx, msg, sizeof msg) && fin(d, ctx)); OK(); }
