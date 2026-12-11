#!/usr/bin/env python3
"""Generate the deprecated-API table used by `lexcipherctl scan`.

    tools/legacy-symbols.py TAG LIBCRYPTO.num LIBSSL.num > crates/lexcipherctl/src/scan_table.rs

TAG is the OpenSSL tag the two files come from (e.g. openssl-3.5.10). Get them with:

    curl -sSfLO https://raw.githubusercontent.com/openssl/openssl/$TAG/util/libcrypto.num
    curl -sSfLO https://raw.githubusercontent.com/openssl/openssl/$TAG/util/libssl.num

Only symbols OpenSSL itself marks DEPRECATEDIN_* are considered. Of those, the table keeps
the ones that run a cryptographic primitive (or install code) without going through a
provider: low-level digests, cipher key setup / encryption, HMAC_* / CMAC_*, RSA / DSA /
DH / EC key generation, signing, encryption and key agreement, engines, and custom method
tables. Accessors, constructors and printing functions (RSA_new, DH_get0_p, ...) run no
primitive by themselves and are left out, as is libssl (TLS still goes through providers).
SHA1() / SHA256() / HMAC() one-shots are not deprecated in OpenSSL 3: they use EVP, so the
provider sees them, and they are not in the table either.
"""
import re
import sys

# (regex, rust value). First match wins. `C::X` is lexcipher_format::registry::AlgClass.
DIGESTS = {
    "MD2": "MD2", "MD4": "MD4", "MD5": "MD5", "MDC2": "MDC2", "RIPEMD160": "RIPEMD-160",
    "SHA1": "SHA1", "SHA224": "SHA2-224", "SHA256": "SHA2-256", "SHA384": "SHA2-384",
    "SHA512": "SHA2-512", "WHIRLPOOL": "WHIRLPOOL",
}
CIPHERS = [  # symbol prefix -> registry cipher-name prefix (all key sizes and modes)
    ("AES_", "AES-"), ("Camellia_", "CAMELLIA-"), ("DES_", "DES-"), ("RC4", "RC4"),
    ("BF_", "BF-"), ("CAST_", "CAST5-"), ("RC2_", "RC2-"), ("RC5_32_", "RC5-"),
    ("IDEA_", "IDEA-"), ("SEED_", "SEED-"),
]
RULES = [
    # *_options() only return a description string.
    (r"^[A-Za-z0-9]+_options$", None),
    (r"^(%s)(_Init|_Update|_Final|_Transform|_BitUpdate)?$" % "|".join(DIGESTS),
     lambda m: 'U::Alg(C::Digest, "%s")' % DIGESTS[m.group(1)]),
    (r"^HMAC(_Init|_Init_ex|_Update|_Final)$", lambda m: 'U::Alg(C::Mac, "HMAC")'),
    (r"^CMAC_(Init|Update|Final|resume)$", lambda m: 'U::Alg(C::Mac, "CMAC")'),
    (r"^RSA_(sign|verify|private_encrypt|public_decrypt|sign_ASN1_OCTET_STRING|"
     r"verify_ASN1_OCTET_STRING|verify_PKCS1_PSS|verify_PKCS1_PSS_mgf1|"
     r"padding_add_PKCS1_PSS|padding_add_PKCS1_PSS_mgf1|padding_add_PKCS1_type_1|"
     r"padding_check_PKCS1_type_1|padding_add_X931|padding_check_X931)$",
     lambda m: 'U::Alg(C::Signature, "RSA")'),
    (r"^RSA_(public_encrypt|private_decrypt|padding_add_PKCS1_OAEP|padding_add_PKCS1_OAEP_mgf1|"
     r"padding_check_PKCS1_OAEP|padding_check_PKCS1_OAEP_mgf1|padding_add_PKCS1_type_2|"
     r"padding_check_PKCS1_type_2|padding_add_none|padding_check_none|padding_add_SSLv23|"
     r"padding_check_SSLv23)$",
     lambda m: 'U::Alg(C::AsymCipher, "RSA")'),
    (r"^RSA_(generate_key|generate_key_ex|generate_multi_prime_key|X931_generate_key_ex|"
     r"X931_derive_ex)$", lambda m: 'U::Alg(C::Keymgmt, "RSA")'),
    (r"^DSA_(sign|verify|do_sign|do_verify|sign_setup)$", lambda m: 'U::Alg(C::Signature, "DSA")'),
    (r"^DSA_(generate_key|generate_parameters|generate_parameters_ex)$",
     lambda m: 'U::Alg(C::Keymgmt, "DSA")'),
    (r"^DH_(generate_key|generate_parameters|generate_parameters_ex)$",
     lambda m: 'U::Alg(C::Keymgmt, "DH")'),
    (r"^DH_(compute_key|compute_key_padded)$", lambda m: 'U::Alg(C::KeyExch, "DH")'),
    (r"^DH_KDF_X9_42$", lambda m: 'U::Alg(C::Kdf, "X942KDF-ASN1")'),
    (r"^EC_KEY_generate_key$", lambda m: 'U::Alg(C::Keymgmt, "EC")'),
    (r"^ECDSA_(sign|sign_ex|do_sign|do_sign_ex|sign_setup|verify|do_verify)$",
     lambda m: 'U::Alg(C::Signature, "ECDSA")'),
    (r"^ECDH_compute_key$", lambda m: 'U::Alg(C::KeyExch, "ECDH")'),
    (r"^ECDH_KDF_X9_62$", lambda m: 'U::Alg(C::Kdf, "X963KDF")'),
    # Engines run their own implementations, outside every provider.
    (r"^ENGINE_(by_id|init|load_builtin_engines|load_private_key|load_public_key|"
     r"load_ssl_client_cert|set_default|set_default_.*|get_default_.*)$",
     lambda m: 'U::Outside("ENGINE")'),
    (r"^RAND_set_rand_(engine|method)$", lambda m: 'U::Outside("ENGINE")'),
    # Custom method tables: the application supplies the implementation itself.
    (r"^(EVP_MD_meth_new|EVP_CIPHER_meth_new|EVP_PKEY_meth_new|RSA_meth_new|DSA_meth_new|"
     r"DH_meth_new|EC_KEY_METHOD_new)$", lambda m: 'U::Outside("custom-method")'),
]


def classify(sym):
    for pre, fam in CIPHERS:
        if sym.startswith(pre) and not sym.endswith("_options"):
            return 'U::Cipher("%s")' % fam
    for rx, f in RULES:
        m = re.match(rx, sym)
        if m:
            return f(m) if f else None
    return None


def deprecated(path):
    out = set()
    for line in open(path):
        parts = line.split()
        if len(parts) >= 4 and "DEPRECATEDIN_" in parts[3] and "FUNCTION" in parts[3] \
                and not parts[3].startswith("NOEXIST"):
            out.add(parts[0])
    return out


def main():
    if len(sys.argv) != 4:
        sys.exit(__doc__)
    tag, crypto, ssl = sys.argv[1:]
    syms = deprecated(crypto) | deprecated(ssl)
    rows = sorted((s, v) for s in syms if (v := classify(s)))
    print("// @generated by tools/legacy-symbols.py from OpenSSL %s util/libcrypto.num and" % tag)
    print("// util/libssl.num: %d deprecated functions, %d of which run a primitive outside" % (len(syms), len(rows)))
    print("// the providers. Do not edit; re-run the generator.")
    print("use super::{C, U};")
    print("")
    print("pub(super) const OPENSSL_TAG: &str = \"%s\";" % tag)
    print("")
    print("/// Sorted by symbol (binary search).")
    print("#[rustfmt::skip]")
    print("pub(super) static LEGACY: &[(&str, U)] = &[")
    for s, v in rows:
        print('    ("%s", %s),' % (s, v))
    print("];")
    print("%d deprecated, %d kept" % (len(syms), len(rows)), file=sys.stderr)


main()
