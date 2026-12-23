/* Legacy-API and bypass checks for liblexcipher_guard.so (tests/integration/guard.sh).
 * Every check is written as "what an application would do"; under the guard each
 * denied case must fail and each allowed case must work. Prints PASS/FAIL lines and
 * exits non-zero on any FAIL.
 *   guard            run all checks
 *   guard abort-rc4  call RC4_set_key (must abort under the guard)
 *   guard noconfig   OPENSSL_INIT_NO_LOAD_CONFIG, then hash with MD5 (exit 0 = not served)
 *   guard appname    OPENSSL_INIT_set_config_appname("bogus") + flags without DEFAULT_SECTION
 *                    and with CONF_MFLAGS_NO_DSO, then hash with MD5 (exit 0 = not served)
 *   guard conf FILE  load FILE with CONF_modules_load_file_ex into a new context,
 *                    then hash with MD5 (exit 0 = not served; the guard aborts instead
 *                    if FILE manages to activate `default` next to lexcipher) */
#define OPENSSL_SUPPRESS_DEPRECATED
#include <dlfcn.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
#include <openssl/aes.h>
#include <openssl/bn.h>
#include <openssl/conf.h>
#include <openssl/crypto.h>
#include <openssl/dh.h>
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/md5.h>
#include <openssl/obj_mac.h>
#include <openssl/provider.h>
#include <openssl/rc4.h>
#include <openssl/rsa.h>
#include <openssl/sha.h>

static int fails;
static void check(int ok, const char *what) {
    printf("%s  %s\n", ok ? "PASS" : "FAIL", what);
    if (!ok) fails++;
    ERR_clear_error();
}

static int rsa_gen(int bits) {
    RSA *r = RSA_new();
    BIGNUM *e = BN_new();
    BN_set_word(e, RSA_F4);
    int ok = RSA_generate_key_ex(r, bits, e, NULL);
    BN_free(e);
    RSA_free(r);
    return ok;
}

/* A DH key on the named group without DH_generate_key (which the guard may refuse):
 * private x, public g^x mod p. */
static DH *dh_key(int nid) {
    DH *d = DH_new_by_nid(nid);
    BIGNUM *x = BN_new(), *y = BN_new();
    BN_CTX *c = BN_CTX_new();
    BN_set_word(x, 0x12345679);
    BN_mod_exp(y, DH_get0_g(d), x, DH_get0_p(d), c);
    BN_CTX_free(c);
    DH_set0_key(d, y, x);
    return d;
}

static int dh_derive(int nid) {
    DH *d = dh_key(nid);
    unsigned char s[1024];
    int n = DH_compute_key(s, DH_get0_pub_key(d), d);
    DH_free(d);
    return n;
}

static int dh_gen(int nid) {
    DH *d = DH_new_by_nid(nid);
    int ok = DH_generate_key(d);
    DH_free(d);
    return ok;
}

static EC_KEY *ec_gen(int nid, int *ok) {
    EC_KEY *k = EC_KEY_new_by_curve_name(nid);
    *ok = k && EC_KEY_generate_key(k);
    return k;
}

/* lexcipher exports a denied digest and refuses it at use, so "served" means hashing
 * works, not that the fetch finds it (a fallback to `default` would hash). */
/* default / legacy loads are answered with the built-in null provider */
static int is_null_prov(OSSL_PROVIDER *p) {
    return p != NULL && strcmp(OSSL_PROVIDER_get0_name(p), "null") == 0;
}

static int md5_served(OSSL_LIB_CTX *c) {
    EVP_MD *m = EVP_MD_fetch(c, "MD5", NULL);
    unsigned char out[EVP_MAX_MD_SIZE];
    int ok = m && EVP_Digest("x", 1, out, NULL, m, NULL);
    EVP_MD_free(m);
    ERR_clear_error();
    return ok;
}

static int child_status(const char *self, const char *mode) {
    pid_t p = fork();
    if (p == 0) {
        execl(self, self, mode, getenv("GUARD_TEST_EVIL_CONF"), (char *)NULL);
        _exit(127);
    }
    int st = 0;
    waitpid(p, &st, 0);
    return st;
}

static int child_aborts(const char *self, const char *mode) {
    int st = child_status(self, mode);
    return WIFSIGNALED(st) && WTERMSIG(st) == SIGABRT;
}

int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "abort-rc4") == 0) {
        RC4_KEY k;
        RC4_set_key(&k, 16, (const unsigned char *)"0123456789abcdef");
        return 0; /* only reached without the guard */
    }
    if (argc > 1 && strcmp(argv[1], "noconfig") == 0) {
        OPENSSL_init_crypto(OPENSSL_INIT_NO_LOAD_CONFIG, NULL);
        return md5_served(NULL);
    }
    if (argc > 1 && strcmp(argv[1], "appname") == 0) {
        OPENSSL_INIT_SETTINGS *s = OPENSSL_INIT_new();
        OPENSSL_INIT_set_config_appname(s, "bogus");
        OPENSSL_INIT_set_config_file_flags(s, CONF_MFLAGS_IGNORE_MISSING_FILE | CONF_MFLAGS_NO_DSO);
        OPENSSL_init_crypto(OPENSSL_INIT_LOAD_CONFIG, s);
        OPENSSL_INIT_free(s);
        EVP_MD *sha = EVP_MD_fetch(NULL, "SHA2-256", NULL);
        int bad = md5_served(NULL) || (sha == NULL);
        EVP_MD_free(sha);
        return bad;
    }
    if (argc > 2 && strcmp(argv[1], "conf") == 0) {
        OSSL_LIB_CTX *c = OSSL_LIB_CTX_new();
        CONF_modules_load_file_ex(c, argv[2], NULL, 0);
        int served = md5_served(c);
        OSSL_LIB_CTX_free(c);
        return served;
    }
    unsigned char key32[32] = {1}, key16[16] = {1}, out[64];
    unsigned int outlen = 0;

    /* digests */
    MD5_CTX m5; SHA256_CTX s256; SHA_CTX s1;
    check(MD5_Init(&m5) == 0, "MD5_Init denied");
    check(SHA1_Init(&s1) == 0, "SHA1_Init denied");
    check(SHA256_Init(&s256) == 1, "SHA256_Init allowed");
    check(MD5((const unsigned char *)"x", 1, out) == NULL, "MD5() one-shot denied");
    check(SHA256((const unsigned char *)"x", 1, out) != NULL, "SHA256() one-shot allowed");

    /* HMAC_CTX: key length and digest */
    HMAC_CTX *h = HMAC_CTX_new();
    check(HMAC_Init_ex(h, key16, 16, EVP_sha256(), NULL) == 0, "HMAC_Init_ex 16-byte key denied (hmac.min_key_len 32)");
    check(HMAC_Init_ex(h, key32, 32, EVP_sha256(), NULL) == 1, "HMAC_Init_ex 32-byte key allowed");
    check(HMAC_Init_ex(h, key32, 32, EVP_sha1(), NULL) == 0, "HMAC_Init_ex with SHA-1 denied");
    HMAC_CTX_free(h);
    check(HMAC(EVP_sha256(), key16, 16, (const unsigned char *)"x", 1, out, &outlen) == NULL, "HMAC() one-shot 16-byte key denied");

    /* symmetric key setup */
    AES_KEY ak;
    check(AES_set_encrypt_key(key16, 128, &ak) < 0, "AES_set_encrypt_key 128 denied");
    check(AES_set_encrypt_key(key32, 256, &ak) == 0, "AES_set_encrypt_key 256 allowed");
    check(child_aborts(argv[0], "abort-rc4"), "RC4_set_key aborts the process");

    /* RSA */
    check(rsa_gen(2048) == 0, "RSA_generate_key_ex 2048 denied");
    check(rsa_gen(3072) == 1, "RSA_generate_key_ex 3072 allowed");

    /* DH: dh.keygen / dh.keyexch 3072..8192 */
    check(dh_gen(NID_ffdhe2048) == 0, "DH_generate_key ffdhe2048 denied (dh.keygen min_bits 3072)");
    check(dh_gen(NID_ffdhe3072) == 1, "DH_generate_key ffdhe3072 allowed");
    check(dh_gen(NID_ffdhe8192) == 1, "DH_generate_key ffdhe8192 allowed (max_bits 8192)");
    check(dh_derive(NID_ffdhe2048) < 0, "DH_compute_key on ffdhe2048 denied (dh.keyexch)");
    check(dh_derive(NID_ffdhe3072) > 0, "DH_compute_key on ffdhe3072 allowed");
    DH *pg = DH_new();
    check(DH_generate_parameters_ex(pg, 1024, DH_GENERATOR_2, NULL) == 0, "DH_generate_parameters_ex 1024 denied");
    DH_free(pg);

    /* EC */
    int ok;
    EC_KEY *p256 = ec_gen(NID_X9_62_prime256v1, &ok);
    check(!ok, "EC_KEY_generate_key P-256 denied");
    EC_KEY *p384 = ec_gen(NID_secp384r1, &ok);
    check(ok, "EC_KEY_generate_key P-384 allowed");
    unsigned char dg[32] = {0};
    ECDSA_SIG *sig = ECDSA_do_sign(dg, 32, p384);
    check(sig != NULL, "ECDSA_do_sign P-384 allowed");
    ECDSA_SIG_free(sig);
    EC_KEY_free(p256);
    EC_KEY_free(p384);

    /* stepping around the provider */
    /* default / legacy: answered with the null provider (pyca/cryptography aborts on NULL);
     * neither becomes active */
    check(is_null_prov(OSSL_PROVIDER_load(NULL, "default")), "OSSL_PROVIDER_load(default) answered with null");
    check(is_null_prov(OSSL_PROVIDER_load(NULL, "legacy")), "OSSL_PROVIDER_load(legacy) answered with null");
    check(is_null_prov(OSSL_PROVIDER_try_load(NULL, "default", 1)), "OSSL_PROVIDER_try_load(default) answered with null");
    check(is_null_prov(OSSL_PROVIDER_load(NULL, "/usr/lib64/ossl-modules/legacy.so")), "legacy by module path answered with null");
    check(!OSSL_PROVIDER_available(NULL, "default"), "default provider not active");
    check(!OSSL_PROVIDER_available(NULL, "legacy"), "legacy provider not active");
    OSSL_PROVIDER *rp = OSSL_PROVIDER_load(NULL, "default");
    check(is_null_prov(rp) && ERR_peek_error() == 0, "redirect leaves no error on the queue");
    check(OSSL_PROVIDER_load(NULL, "fips") == NULL, "OSSL_PROVIDER_load(fips) still refused");
    check(OSSL_PROVIDER_set_default_search_path(NULL, "/tmp") == 0, "OSSL_PROVIDER_set_default_search_path refused");
    check(!md5_served(NULL), "EVP MD5 still refused in the default context");

    OSSL_LIB_CTX *lc = OSSL_LIB_CTX_new();
    check(!md5_served(lc), "new OSSL_LIB_CTX does not fall back to default (MD5)");
    EVP_MD *sha = EVP_MD_fetch(lc, "SHA2-256", NULL);
    check(sha != NULL, "new OSSL_LIB_CTX gets lexcipher (SHA2-256)");
    EVP_MD_free(sha);
    OSSL_LIB_CTX_free(lc);

    /* dlopen + dlsym (Python ctypes, JNI, plugins) */
    void *lib = dlopen(getenv("GUARD_TEST_LIBCRYPTO"), RTLD_NOW);
    OSSL_PROVIDER *(*load)(OSSL_LIB_CTX *, const char *) = lib ? (void *)dlsym(lib, "OSSL_PROVIDER_load") : NULL;
    check(load && is_null_prov(load(NULL, "default")), "dlsym(handle, OSSL_PROVIDER_load)(default) answered with null");
    int (*md5init)(MD5_CTX *) = lib ? (void *)dlsym(lib, "MD5_Init") : NULL;
    check(md5init && md5init(&m5) == 0, "dlsym(handle, MD5_Init) denied");

    int st = child_status(argv[0], "noconfig");
    check(WIFEXITED(st) && WEXITSTATUS(st) == 0, "OPENSSL_INIT_NO_LOAD_CONFIG ignored (MD5 still not served)");

    st = child_status(argv[0], "appname");
    check(WIFEXITED(st) && WEXITSTATUS(st) == 0, "OPENSSL_INIT_set_config_appname + flags ignored (MD5 still not served)");

    st = child_status(argv[0], "conf");
    check((WIFEXITED(st) && WEXITSTATUS(st) == 0) || (WIFSIGNALED(st) && WTERMSIG(st) == SIGABRT),
          "app-loaded config activating default: MD5 still not served");

    /* environment */
    const char *conf = getenv("OPENSSL_CONF");
    const char *want = getenv("LEXCIPHER_TEST_GUARD_CONF");
    check(conf && want && strcmp(conf, want) == 0, "OPENSSL_CONF pinned to the lexcipher config");

    printf("%d failure(s)\n", fails);
    return fails != 0;
}
