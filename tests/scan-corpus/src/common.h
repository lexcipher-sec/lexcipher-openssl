/* Shared by the scan corpus (tests/scan-corpus). Each positive program makes one
 * deprecated low-level call and prints "bypass ok" when that call really ran: the
 * provider and its policy never see it. */
#define OPENSSL_SUPPRESS_DEPRECATED
#include <stdio.h>
#include <string.h>
#define CHECK(c) do { if (!(c)) { fprintf(stderr, "%s:%d: %s failed\n", __FILE__, __LINE__, #c); return 1; } } while (0)
#define OK() do { puts("bypass ok"); return 0; } while (0)
static const unsigned char msg[] = "lexcipher scan corpus";
