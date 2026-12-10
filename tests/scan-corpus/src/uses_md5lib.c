#include "common.h"
int md5lib_digest(unsigned char out[16]);
int main(void) { unsigned char d[16]; CHECK(md5lib_digest(d)); OK(); }
