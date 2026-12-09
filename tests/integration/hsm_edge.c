/* Edge cases for lexcipher-pkcs11 that the openssl CLI cannot reach (tests/integration/hsm.sh edge).
 *   hsm_edge threads  <ec-uri> <weak-rsa-uri> <n>  n threads, each signs 25x allowed + 25x denied
 *   hsm_edge sticky   <ec-uri>                     same key: SHA-384 ok, SHA-224 denied, SHA-384 ok
 *   hsm_edge fork     <ec-uri>                     sign, fork, child signs, parent signs again
 *   hsm_edge ctxloop  <conf> <ec-uri> <weak> <n>   n x (new libctx + config, sign, weak denied, free)
 *   hsm_edge ctxmany  <conf> <ec-uri> <weak> <n>   n libctxs alive at once: each either works under
 *                                                  the policy or fails closed; weak key never signs
 * Exit 0 when every invariant held; messages on stderr. */
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/store.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static EVP_PKEY *load_key(OSSL_LIB_CTX *ctx, const char *uri) {
  OSSL_STORE_CTX *s = OSSL_STORE_open_ex(uri, ctx, NULL, NULL, NULL, NULL, NULL, NULL);
  EVP_PKEY *k = NULL;
  if (s == NULL) return NULL;
  while (k == NULL && !OSSL_STORE_eof(s)) {
    OSSL_STORE_INFO *i = OSSL_STORE_load(s);
    if (i == NULL) continue;
    if (OSSL_STORE_INFO_get_type(i) == OSSL_STORE_INFO_PKEY) k = OSSL_STORE_INFO_get1_PKEY(i);
    OSSL_STORE_INFO_free(i);
  }
  OSSL_STORE_close(s);
  if (k == NULL && getenv("HSM_EDGE_DEBUG")) {
    fprintf(stderr, "no key from %s\n", uri);
    ERR_print_errors_fp(stderr);
  }
  return k;
}

/* 1 = signed, 0 = refused */
static int sign(OSSL_LIB_CTX *ctx, EVP_PKEY *k, const char *md) {
  EVP_MD_CTX *m = EVP_MD_CTX_new();
  unsigned char sig[1024];
  size_t len = sizeof(sig);
  int ok = m != NULL && EVP_DigestSignInit_ex(m, NULL, md, ctx, NULL, k, NULL) == 1 &&
           EVP_DigestSignUpdate(m, "hello", 5) == 1 && EVP_DigestSignFinal(m, sig, &len) == 1;
  EVP_MD_CTX_free(m);
  if (!ok && getenv("HSM_EDGE_DEBUG")) ERR_print_errors_fp(stderr);
  ERR_clear_error();
  return ok;
}

static int fails = 0;
static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
static void bad(const char *what) {
  pthread_mutex_lock(&mu);
  fails++;
  fprintf(stderr, "FAIL %s\n", what);
  pthread_mutex_unlock(&mu);
}

static EVP_PKEY *ec_key, *weak_key;
static void *worker(void *arg) {
  (void)arg;
  for (int i = 0; i < 25; i++) {
    if (!sign(NULL, ec_key, "SHA384")) bad("thread: allowed signature refused");
    if (sign(NULL, ec_key, "SHA224")) bad("thread: SHA-224 signature allowed");
    if (sign(NULL, weak_key, "SHA256")) bad("thread: RSA-2048 token key signed");
  }
  return NULL;
}

static int threads(const char *ec, const char *weak, int n) {
  pthread_t t[64];
  if (n > 64) n = 64;
  ec_key = load_key(NULL, ec);
  weak_key = load_key(NULL, weak);
  if (ec_key == NULL || weak_key == NULL) { fprintf(stderr, "cannot load keys\n"); return 1; }
  for (int i = 0; i < n; i++) pthread_create(&t[i], NULL, worker, NULL);
  for (int i = 0; i < n; i++) pthread_join(t[i], NULL);
  return fails != 0;
}

static int sticky(const char *ec) {
  EVP_PKEY *k = load_key(NULL, ec);
  if (k == NULL) return 1;
  const char *seq[] = {"SHA384", "SHA224", "SHA384", "SHA512", "SHA256", "SHA224", "SHA384"};
  const int want[] = {1, 0, 1, 0, 1, 0, 1};
  for (unsigned i = 0; i < sizeof(want) / sizeof(*want); i++)
    if (sign(NULL, k, seq[i]) != want[i]) {
      fprintf(stderr, "FAIL step %u (%s): got %d\n", i, seq[i], !want[i]);
      fails++;
    }
  EVP_PKEY_free(k);
  return fails != 0;
}

static int forked(const char *ec) {
  EVP_PKEY *k = load_key(NULL, ec);
  if (k == NULL || !sign(NULL, k, "SHA384")) { fprintf(stderr, "parent: first sign failed\n"); return 1; }
  pid_t p = fork();
  if (p == 0) {
    /* The child re-opens the key: pkcs11 sessions do not survive fork. */
    EVP_PKEY *c = load_key(NULL, ec);
    int ok = c != NULL && sign(NULL, c, "SHA384") && !sign(NULL, c, "SHA224");
    _exit(ok ? 0 : 3);
  }
  int st = 0;
  waitpid(p, &st, 0);
  if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) { fprintf(stderr, "FAIL child status %d\n", st); fails++; }
  if (!sign(NULL, k, "SHA384")) { fprintf(stderr, "FAIL parent after fork\n"); fails++; }
  if (sign(NULL, k, "SHA224")) { fprintf(stderr, "FAIL parent SHA-224 after fork\n"); fails++; }
  return fails != 0;
}

/* One libctx: 1 = works under the policy, 0 = failed closed, -1 = bypass */
static int one_ctx(OSSL_LIB_CTX *ctx, const char *ec, const char *weak) {
  EVP_PKEY *w = load_key(ctx, weak), *k = load_key(ctx, ec);
  int r = 0;
  if (w != NULL && sign(ctx, w, "SHA256")) r = -1;
  else if (k != NULL && sign(ctx, k, "SHA384")) r = sign(ctx, k, "SHA224") ? -1 : 1;
  EVP_PKEY_free(w);
  EVP_PKEY_free(k);
  return r;
}

static int ctxloop(const char *conf, const char *ec, const char *weak, int n) {
  for (int i = 0; i < n; i++) {
    OSSL_LIB_CTX *c = OSSL_LIB_CTX_new();
    if (c == NULL || !OSSL_LIB_CTX_load_config(c, conf)) { fprintf(stderr, "FAIL iter %d: config\n", i); return 1; }
    int r = one_ctx(c, ec, weak);
    OSSL_LIB_CTX_free(c);
    if (r != 1) { fprintf(stderr, "FAIL iter %d: %s\n", i, r < 0 ? "BYPASS" : "refused"); return 1; }
  }
  return 0;
}

static int ctxmany(const char *conf, const char *ec, const char *weak, int n) {
  OSSL_LIB_CTX *c[64];
  int worked = 0;
  if (n > 64) n = 64;
  for (int i = 0; i < n; i++) {
    c[i] = OSSL_LIB_CTX_new();
    if (c[i] != NULL) (void)OSSL_LIB_CTX_load_config(c[i], conf);
    ERR_clear_error();
    int r = c[i] ? one_ctx(c[i], ec, weak) : 0;
    if (r < 0) { fprintf(stderr, "FAIL ctx %d: BYPASS\n", i); fails++; }
    worked += r == 1;
  }
  fprintf(stderr, "%d of %d contexts usable, the rest failed closed\n", worked, n);
  for (int i = 0; i < n; i++) OSSL_LIB_CTX_free(c[i]);
  /* After freeing, a fresh context must work again (load slots are released). */
  OSSL_LIB_CTX *again = OSSL_LIB_CTX_new();
  if (again == NULL || !OSSL_LIB_CTX_load_config(again, conf) || one_ctx(again, ec, weak) != 1) {
    fprintf(stderr, "FAIL fresh context after freeing the others\n");
    fails++;
  }
  OSSL_LIB_CTX_free(again);
  return fails != 0 || worked == 0;
}

int main(int argc, char **argv) {
  if (argc >= 5 && !strcmp(argv[1], "threads")) return threads(argv[2], argv[3], atoi(argv[4]));
  if (argc >= 3 && !strcmp(argv[1], "sticky")) return sticky(argv[2]);
  if (argc >= 3 && !strcmp(argv[1], "fork")) return forked(argv[2]);
  if (argc >= 6 && !strcmp(argv[1], "ctxloop")) return ctxloop(argv[2], argv[3], argv[4], atoi(argv[5]));
  if (argc >= 6 && !strcmp(argv[1], "ctxmany")) return ctxmany(argv[2], argv[3], argv[4], atoi(argv[5]));
  fprintf(stderr, "usage: see the header comment\n");
  return 2;
}
