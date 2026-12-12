//! No bindgen/libclang. Constants and struct layouts are *generated from the
//! system OpenSSL headers* by compiling and running a tiny C program, so the Rust values
//! cannot drift from the headers we link against. Function signatures are hand-written
//! in `src/lib.rs` and kept small.

use std::{env, fs, path::PathBuf, process::Command};

const INT_CONSTS: &[&str] = &[
    // operations
    "OSSL_OP_DIGEST",
    "OSSL_OP_CIPHER",
    "OSSL_OP_MAC",
    "OSSL_OP_KDF",
    "OSSL_OP_RAND",
    "OSSL_OP_KEYMGMT",
    "OSSL_OP_KEYEXCH",
    "OSSL_OP_SIGNATURE",
    "OSSL_OP_ASYM_CIPHER",
    "OSSL_OP_KEM",
    "OSSL_OP_ENCODER",
    "OSSL_OP_DECODER",
    "OSSL_OP_STORE",
    "OSSL_OP__HIGHEST",
    // core upcalls we use
    "OSSL_FUNC_CORE_GET_PARAMS",
    // provider functions we export
    "OSSL_FUNC_PROVIDER_TEARDOWN",
    "OSSL_FUNC_PROVIDER_GETTABLE_PARAMS",
    "OSSL_FUNC_PROVIDER_GET_PARAMS",
    "OSSL_FUNC_PROVIDER_QUERY_OPERATION",
    "OSSL_FUNC_PROVIDER_UNQUERY_OPERATION",
    "OSSL_FUNC_PROVIDER_GET_CAPABILITIES",
    // keymgmt
    "OSSL_FUNC_KEYMGMT_GEN_INIT",
    "OSSL_FUNC_KEYMGMT_GEN_SET_TEMPLATE",
    "OSSL_FUNC_KEYMGMT_GEN_SET_PARAMS",
    "OSSL_FUNC_KEYMGMT_GEN_SETTABLE_PARAMS",
    "OSSL_FUNC_KEYMGMT_GEN",
    "OSSL_FUNC_KEYMGMT_GEN_CLEANUP",
    "OSSL_FUNC_KEYMGMT_GET_PARAMS",
    "OSSL_FUNC_KEYMGMT_FREE",
    "OSSL_FUNC_KEYMGMT_NEW",
    // newctx of every operation (audit-mode use events)
    "OSSL_FUNC_DIGEST_NEWCTX",
    // digest (table-denied digests: refused at use, see ops.rs)
    "OSSL_FUNC_DIGEST_UPDATE",
    "OSSL_FUNC_DIGEST_FINAL",
    "OSSL_FUNC_DIGEST_DIGEST",
    "OSSL_FUNC_DIGEST_FREECTX",
    "OSSL_FUNC_DIGEST_DUPCTX",
    "OSSL_FUNC_CIPHER_NEWCTX",
    "OSSL_FUNC_RAND_NEWCTX",
    "OSSL_FUNC_KEM_NEWCTX",
    // keyexch
    "OSSL_FUNC_KEYEXCH_NEWCTX",
    "OSSL_FUNC_KEYEXCH_INIT",
    "OSSL_FUNC_KEYEXCH_DERIVE",
    "OSSL_FUNC_KEYEXCH_FREECTX",
    "OSSL_FUNC_KEYEXCH_DUPCTX",
    // kdf
    "OSSL_FUNC_KDF_NEWCTX",
    "OSSL_FUNC_KDF_DUPCTX",
    "OSSL_FUNC_KDF_FREECTX",
    "OSSL_FUNC_KDF_RESET",
    "OSSL_FUNC_KDF_DERIVE",
    "OSSL_FUNC_KDF_SET_CTX_PARAMS",
    // mac
    "OSSL_FUNC_MAC_NEWCTX",
    "OSSL_FUNC_MAC_DUPCTX",
    "OSSL_FUNC_MAC_FREECTX",
    "OSSL_FUNC_MAC_INIT",
    "OSSL_FUNC_MAC_FINAL",
    "OSSL_FUNC_MAC_SET_CTX_PARAMS",
    // asym cipher
    "OSSL_FUNC_ASYM_CIPHER_NEWCTX",
    "OSSL_FUNC_ASYM_CIPHER_ENCRYPT_INIT",
    "OSSL_FUNC_ASYM_CIPHER_ENCRYPT",
    "OSSL_FUNC_ASYM_CIPHER_DECRYPT_INIT",
    "OSSL_FUNC_ASYM_CIPHER_DECRYPT",
    "OSSL_FUNC_ASYM_CIPHER_FREECTX",
    "OSSL_FUNC_ASYM_CIPHER_DUPCTX",
    "OSSL_FUNC_ASYM_CIPHER_GET_CTX_PARAMS",
    // evp
    "EVP_PKEY_PUBLIC_KEY",
    // signature
    "OSSL_FUNC_SIGNATURE_NEWCTX",
    "OSSL_FUNC_SIGNATURE_SIGN_INIT",
    "OSSL_FUNC_SIGNATURE_SIGN",
    "OSSL_FUNC_SIGNATURE_VERIFY_INIT",
    "OSSL_FUNC_SIGNATURE_VERIFY",
    "OSSL_FUNC_SIGNATURE_FREECTX",
    "OSSL_FUNC_SIGNATURE_DUPCTX",
    "OSSL_FUNC_SIGNATURE_GET_CTX_PARAMS",
    "OSSL_FUNC_SIGNATURE_SET_CTX_PARAMS",
    "OSSL_FUNC_SIGNATURE_DIGEST_SIGN_INIT",
    "OSSL_FUNC_SIGNATURE_DIGEST_VERIFY_INIT",
    "OSSL_FUNC_SIGNATURE_VERIFY_RECOVER_INIT",
    "OSSL_FUNC_SIGNATURE_VERIFY_RECOVER",
    "OSSL_FUNC_SIGNATURE_DIGEST_SIGN_UPDATE",
    "OSSL_FUNC_SIGNATURE_DIGEST_VERIFY_UPDATE",
    "OSSL_FUNC_SIGNATURE_DIGEST_SIGN_FINAL",
    "OSSL_FUNC_SIGNATURE_DIGEST_VERIFY_FINAL",
    "OSSL_FUNC_SIGNATURE_DIGEST_SIGN",
    "OSSL_FUNC_SIGNATURE_DIGEST_VERIFY",
    // param types
    "OSSL_PARAM_INTEGER",
    "OSSL_PARAM_UNSIGNED_INTEGER",
    "OSSL_PARAM_REAL",
    "OSSL_PARAM_UTF8_STRING",
    "OSSL_PARAM_OCTET_STRING",
    "OSSL_PARAM_UTF8_PTR",
    "OSSL_PARAM_OCTET_PTR",
    // errors
    "ERR_LIB_PROV",
    "ERR_R_OPERATION_FAIL",
    "ERR_R_UNSUPPORTED",
    "ERR_R_INIT_FAIL",
];

/// Optional: present only in newer headers. Emitted as `Option<c_int>`.
const OPT_INT_CONSTS: &[&str] = &[
    "OSSL_OP_SKEYMGMT",
    "OSSL_FUNC_KEYMGMT_GEN_GET_PARAMS",
    "OSSL_FUNC_KEYMGMT_GEN_GETTABLE_PARAMS",
    // 3.4+: one-shot "sign message" API (composite sigalgs)
    "OSSL_FUNC_SIGNATURE_SIGN_MESSAGE_INIT",
    "OSSL_FUNC_SIGNATURE_SIGN_MESSAGE_UPDATE",
    "OSSL_FUNC_SIGNATURE_SIGN_MESSAGE_FINAL",
    "OSSL_FUNC_SIGNATURE_VERIFY_MESSAGE_UPDATE",
    "OSSL_FUNC_SIGNATURE_VERIFY_MESSAGE_INIT",
    "OSSL_FUNC_SIGNATURE_VERIFY_MESSAGE_FINAL",
    // 3.5+: opaque-key entry points we cannot inspect → removed from wrapped tables
    "OSSL_FUNC_KEYEXCH_DERIVE_SKEY",
    "OSSL_FUNC_KDF_DERIVE_SKEY",
    "OSSL_FUNC_MAC_INIT_SKEY",
    // 3.3+: XOF squeeze
    "OSSL_FUNC_DIGEST_SQUEEZE",
];

const STR_CONSTS: &[&str] = &[
    "OSSL_PROV_PARAM_NAME",
    "OSSL_PROV_PARAM_VERSION",
    "OSSL_PROV_PARAM_BUILDINFO",
    "OSSL_PROV_PARAM_STATUS",
    "OSSL_PKEY_PARAM_RSA_BITS",
    "OSSL_PKEY_PARAM_RSA_E",
    "OSSL_PKEY_PARAM_BITS",
    "OSSL_SIGNATURE_PARAM_PAD_MODE",
    "OSSL_SIGNATURE_PARAM_DIGEST",
    "OSSL_PKEY_RSA_PAD_MODE_NONE",
    "OSSL_PKEY_RSA_PAD_MODE_PKCSV15",
    "OSSL_PKEY_RSA_PAD_MODE_PSS",
    "OSSL_PKEY_RSA_PAD_MODE_X931",
    "OSSL_CAPABILITY_TLS_GROUP_NAME",
    "OSSL_CAPABILITY_TLS_SIGALG_NAME",
    "OSSL_CAPABILITY_TLS_SIGALG_IANA_NAME",
    "OSSL_PKEY_PARAM_GROUP_NAME",
    "OSSL_PKEY_PARAM_PUB_KEY",
    "OSSL_KDF_PARAM_ITER",
    "OSSL_KDF_PARAM_SALT",
    "OSSL_KDF_PARAM_DIGEST",
    "OSSL_MAC_PARAM_KEY",
    "OSSL_MAC_PARAM_DIGEST",
    "OSSL_ASYM_CIPHER_PARAM_PAD_MODE",
];

/// (rust struct, C type, fields)
const LAYOUTS: &[(&str, &str, &[&str])] = &[
    (
        "OSSL_DISPATCH",
        "OSSL_DISPATCH",
        &["function_id", "function"],
    ),
    (
        "OSSL_ALGORITHM",
        "OSSL_ALGORITHM",
        &[
            "algorithm_names",
            "property_definition",
            "implementation",
            "algorithm_description",
        ],
    ),
    (
        "OSSL_PARAM",
        "OSSL_PARAM",
        &["key", "data_type", "data", "data_size", "return_size"],
    ),
    ("OSSL_ITEM", "OSSL_ITEM", &["id", "ptr"]),
];

fn main() {
    let out = PathBuf::from(env::var("OUT_DIR").unwrap());
    let mut c = String::from(
        "#include <stdio.h>\n#include <stddef.h>\n#include <openssl/core_dispatch.h>\n\
         #include <openssl/core_names.h>\n#include <openssl/params.h>\n#include <openssl/err.h>\n\
         #include <openssl/opensslv.h>\n#include <openssl/evp.h>\nint main(void){\n",
    );
    for n in INT_CONSTS {
        c += &format!("printf(\"pub const {n}: c_int = %d;\\n\", (int)({n}));\n");
    }
    for n in OPT_INT_CONSTS {
        c += &format!(
            "#ifdef {n}\nprintf(\"pub const {n}: Option<c_int> = Some(%d);\\n\", (int)({n}));\n#else\n\
             printf(\"pub const {n}: Option<c_int> = None;\\n\");\n#endif\n"
        );
    }
    for n in STR_CONSTS {
        c += &format!("printf(\"pub const {n}: &CStr = c\\\"%s\\\";\\n\", {n});\n");
    }
    c += "printf(\"pub const OPENSSL_HEADER_VERSION_NUMBER: u64 = 0x%lx;\\n\", (unsigned long)OPENSSL_VERSION_NUMBER);\n";
    for (rs, ct, fields) in LAYOUTS {
        c += &format!(
            "printf(\"const _: () = assert!(core::mem::size_of::<{rs}>() == %zu);\\n\", sizeof({ct}));\n"
        );
        for f in *fields {
            c += &format!(
                "printf(\"const _: () = assert!(core::mem::offset_of!({rs}, {f}) == %zu);\\n\", offsetof({ct}, {f}));\n"
            );
        }
    }
    c += "return 0;}\n";

    let src = out.join("gen_consts.c");
    let exe = out.join("gen_consts");
    fs::write(&src, c).unwrap();

    let cflags = pkg_config(&["--cflags", "libcrypto"]);
    let cc = env::var("CC").unwrap_or_else(|_| "cc".into());
    let st = Command::new(&cc)
        .args(cflags.split_whitespace())
        .arg(&src)
        .arg("-o")
        .arg(&exe)
        .status()
        .unwrap_or_else(|e| panic!("failed to run C compiler `{cc}`: {e}"));
    assert!(
        st.success(),
        "compiling gen_consts.c against OpenSSL headers failed (install openssl-devel)"
    );
    let o = Command::new(&exe).output().expect("running gen_consts");
    assert!(o.status.success());
    fs::write(out.join("consts.rs"), o.stdout).unwrap();

    for tok in pkg_config(&["--libs", "libcrypto"]).split_whitespace() {
        if let Some(p) = tok.strip_prefix("-L") {
            println!("cargo:rustc-link-search=native={p}");
        }
    }
    println!("cargo:rustc-link-lib=dylib=crypto");
    println!("cargo:rerun-if-changed=build.rs");
}

fn pkg_config(args: &[&str]) -> String {
    Command::new("pkg-config")
        .args(args)
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default()
}
