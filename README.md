<p align="center">
  <img src=".github/assets/icon.svg" alt="lexcipher-openssl" width="128">
</p>

<h1 align="center">lexcipher-openssl</h1>

<p align="center">
  <b>Crypto policy, enforced inside every OpenSSL 3 process.</b><br>
  An OpenSSL 3 provider that allows, denies or audits algorithms, key sizes and TLS
  parameters according to one signed policy.
</p>

<p align="center">
  <a href="https://github.com/lexcipher-sec/lexcipher-openssl/actions/workflows/ci.yml"><img src="https://github.com/lexcipher-sec/lexcipher-openssl/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI"></a>
  <img src="https://img.shields.io/badge/OpenSSL-3.5%20%7C%203.6%20%7C%204.0-B3261E" alt="OpenSSL 3.5 | 3.6 | 4.0">
  <img src="https://img.shields.io/badge/rust-1.88%2B-151515" alt="Rust 1.88+">
  <a href="https://github.com/lexcipher-sec/lexcipher-openssl/releases"><img src="https://img.shields.io/github/v/release/lexcipher-sec/lexcipher-openssl?include_prereleases&color=B3261E" alt="release"></a>
  <a href="https://scorecard.dev/viewer/?uri=github.com/lexcipher-sec/lexcipher-openssl"><img src="https://api.scorecard.dev/projects/github.com/lexcipher-sec/lexcipher-openssl/badge" alt="OpenSSF Scorecard"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-151515" alt="Apache-2.0"></a>
</p>

---

> **Status: pre-release (0.x).** The policy format, YAML schema and CLI may change in
> minor releases. See the [changelog](CHANGELOG.md).

## What it does

Applications keep calling OpenSSL exactly as they do today. `lexcipher` loads as a
provider in front of the real one (`default` or `fips`) and decides, for every fetch and
every operation, whether the policy allows it:

| Layer | What is checked | How |
|---|---|---|
| Algorithm tables | Digests, ciphers, MACs, KDFs, signatures, KEMs… | Denied algorithms are never offered: the fetch fails. Denied digests are listed but refused at use, so code that only probes for them (Python `hashlib.md5`) still loads |
| Operations | RSA / EC key sizes, curves, paddings, digests, PBKDF2 iterations, HMAC keys | Checked at `init` / keygen time |
| TLS capabilities | TLS groups and signature algorithms | Filtered from what the provider advertises to libssl |
| TLS configuration | Protocol versions, cipher suites | Generated libssl / crypto-policies configuration |
| X.509 chains | Certificate-chain signature digests (`x509.chain_signature`) | Enforced by `lexcipher-guard` (`X509_verify_cert`) without restricting handshake signatures |
| PKCS#11 token keys | The same operation rules for keys held in an HSM or token | A second load, `lexcipher-pkcs11`, wraps pkcs11-provider ([docs/pkcs11.md](docs/pkcs11.md)) |

Every rule can be `enforce` (refuse) or `audit` (allow and log), and every decision can
be sent to `lexcipher-auditd`.

**Fail closed.** If the policy is missing, unsigned, expired, corrupted or older than the
installed one, the provider refuses to load, and a guard provider stops OpenSSL from
quietly falling back to `default`.

**Legacy APIs and bypasses.** A provider only sees what goes through providers. OpenSSL 3
still implements the deprecated low-level APIs (`MD5_Init`, `HMAC_Init_ex`,
`AES_set_encrypt_key`, `RSA_sign`, `ECDSA_do_sign`…) inside libcrypto, and any program can
load the `default` provider itself or point `OPENSSL_CONF` somewhere else. This is true
of the stock FIPS provider too. The optional guard (`liblexcipher_guard.so`, attached to the programs that need it with
`lexcipherctl guard apply`, below) closes those paths:

| Path | With the guard |
|---|---|
| Legacy digest, HMAC, cipher key setup, RSA, EC, DSA, DH calls | Checked against the same policy and rules; denied calls fail like the API reports failure (the few `void` key-setup functions, e.g. `RC4_set_key`, abort the process) |
| `OSSL_PROVIDER_load(…, "default" / "legacy" / "fips")`, module paths, `add_builtin`, search path | Refused; only `lexcipher`, `lexcipher-pkcs11`, `base`, `null` and names in `/etc/lexcipher/providers.allow` load (raw `pkcs11` included: token keys go through `lexcipher-pkcs11`) |
| `OPENSSL_CONF`, `OPENSSL_MODULES`, `OPENSSL_INIT_NO_LOAD_CONFIG`, a new `OSSL_LIB_CTX` | Configuration is pinned to the lexcipher one; new contexts load it; a config that activates `default` stops the process |
| `dlopen` + `dlsym` (Python `ctypes`, JNI, plugins) | `dlsym` returns the guarded function |
| Engines | `ENGINE_by_id` is refused |
| Certificate chains (`x509.chain_signature`) | `X509_verify_cert` checks every verified certificate in the chain (excluding the trust anchor, which is trusted by configuration, and digestless signature algorithms such as Ed25519 / Ed448 / ML-DSA / SLH-DSA); TLS handshake signatures remain governed by `tls.signature_algorithms`. Internal `libcrypto` callers (`CMS_verify`, `PKCS7_verify`, `OCSP_basic_verify`) bind locally and are not interposed |

The guard does not link libcrypto and does nothing in programs that never load OpenSSL. It cannot reach a
program with its own statically linked OpenSSL (for example some Python builds and
wheels that bundle OpenSSL), a program that issues raw system calls or carries its own
crypto code, or code that deliberately unhooks it from inside the process. Treat it as a
guard against accidental and casual use of weak crypto, not as a sandbox.

**Finding bypasses without hooks: `lexcipherctl scan`.** A read-only scan of ELF files
reports the programs and libraries that would step around the provider, with no preload
and nothing run:

```sh
lexcipherctl scan --policy /etc/lexcipher/policy.bin --out plan.json   # default: /usr/bin /usr/sbin /usr/lib64 /usr/lib /usr/libexec /opt
lexcipherctl scan --root ./image-rootfs --policy policy.bin --format json --fail-on deny   # CI gate for an image
```

| Finding | Meaning |
|---|---|
| `legacy_import` | Imports a deprecated low-level function that runs a primitive without a provider (`MD5_Init`, `AES_set_encrypt_key`, `RSA_sign`, `DH_compute_key`, `ENGINE_by_id`…). The 238 functions are generated from OpenSSL's own `util/libcrypto.num` ([tools/legacy-symbols.py](tools/legacy-symbols.py)) |
| `static_crypto` | Carries its own OpenSSL, BoringSSL or LibreSSL instead of the system `libcrypto` |
| `loads_providers` | Calls `OSSL_PROVIDER_load` / `OSSL_PROVIDER_try_load` itself |

With `--policy` (signature-checked like `check-load`), each finding gets the decision the
policy would take for that algorithm (`allow`, `audit`, `deny`; `audit` where the policy has
key-size or curve rules a static scan cannot see) and a suggested action: `block` for a
packaged file (rpm / deb owner), `guard` for a systemd service, `relink` otherwise, `audit`
when not denied. `plan.json` keeps the list for review (format fixed by ADR 0039 in the design docs).
`--fail-on deny|audit|any|never` sets the exit code (1 on a match, 2 on an error).
A static scan cannot see a function looked up by name at run time (`dlsym`, Python
`ctypes`) or crypto code that is not OpenSSL.

*Accuracy.* CI scans a ground-truth corpus ([tests/scan-corpus](tests/scan-corpus/expected.json)):
one program per legacy family, a shared library, stripped and statically linked binaries,
EVP-only programs, a non-OpenSSL program and a script, and runs every positive under the
provider with `examples/strict.yaml` to show that its legacy call really gets through.
Latest results (CI, examples/strict.yaml):

| Run | TP | FN | FP | Known misses | Skipped | Recall | Precision |
|---|---:|---:|---:|---:|---:|---:|---:|
| Debian 13, OpenSSL 3.5.10 | 19 | 0 | 0 | 1 (`dlsym`) | 0 | 100 % (95 % counting the known miss) | 100 % |
| EL10, OpenSSL 3.5.9 | 16 | 0 | 0 | 1 (`dlsym`) | 3 (no engine headers, no `libcrypto.a`) | 100 % (94 %) | 100 % |

Every positive's legacy call ran under the provider, so each finding is a real bypass. The known miss
(`dlsym("MD5_Init")`) ran too and is not detected. Each CI run writes its table to the job summary
(artifact `scan-accuracy-*`).

**Acting on the scan: `lexcipherctl guard apply`.** `plan.json` is applied per program,
never system-wide. Findings the policy denies or audits get their action; the rest are
skipped:

| Action | What is written | For |
|---|---|---|
| `block` | one rule per file in `/etc/fapolicyd/rules.d/35-lexcipher.rules` (`deny_audit perm=any all : path=…`), then `fagenrules --load` | package-owned programs; needs fapolicyd |
| `guard` | `/etc/systemd/system/<unit>.d/50-lexcipher-guard.conf` with `Environment=LD_PRELOAD=<guard>` for that unit only, then `systemctl daemon-reload` (`--restart` also restarts it) | systemd services |
| `relink` | `patchelf --add-needed <guard>` on the file, after a backup | unpackaged ELF programs (refused for rpm / deb files, which an update would overwrite, and for scripts); needs patchelf |
| `audit` | nothing | findings to watch |

```sh
lexcipherctl guard plan plan.json --set /opt/app/bin/tool=block   # read-only: actions and files
sudo lexcipherctl guard apply plan.json [--dry-run] [--restart]
sudo lexcipherctl guard status       # exit 1 on drift (a file edited, removed or replaced by an update)
sudo lexcipherctl guard rollback     # removes / restores every file and checks the hashes
```

A run is all or nothing: on any error every change of that run is undone. Applying the
same plan again does nothing; a different plan needs a rollback first. Files, hashes,
backups and commands are recorded in `/var/lib/lexcipher/guard/state.json`. `--root DIR`
works on a staged root (no commands run). CI applies and rolls back a plan on a real
host with systemd and fapolicyd, and checks that the files are byte-identical afterwards
([tests/integration/guard-apply.sh](tests/integration/guard-apply.sh)).

*Deprecated:* `lexcipherctl guard enable` preloads the guard into every process through
`/etc/ld.so.preload`. Endpoint security tools report that file as a hijacking technique,
and it puts the guard in programs that never needed it. It still works and prints a
warning; use `scan` + `guard apply` instead (ADR 0039).

**No crypto of its own.** Every algorithm is still implemented by OpenSSL. lexcipher only
decides what may run.

## Components

| Crate | Role |
|---|---|
| `lexcipher-provider` | The OpenSSL 3 provider (`liblexcipher_provider.so`) |
| `lexcipher-guard` | Preload library (`liblexcipher_guard.so`) that applies the policy to OpenSSL's legacy APIs and blocks provider / configuration bypasses |
| `lexcipherctl` | Compiles YAML policies into signed `policy.bin`, generates OpenSSL configuration, installs and rolls back policies |
| `lexcipher-auditd` | Collects audit events: JSON lines, a hash-chained log, Prometheus metrics |
| `lexcipher-format` | The `policy.bin` format, shared by the compiler and the provider (`no_std`) |
| `lexcipher-ossl-sys` | Minimal OpenSSL 3 FFI, generated from the system headers |

## Install

Packages are attached to every [release](https://github.com/lexcipher-sec/lexcipher-openssl/releases):

| System | Command |
|---|---|
| EL10 (AlmaLinux / Rocky / RHEL 10) | `sudo dnf install ./lexcipher-<version>-1.x86_64.rpm` (or `aarch64`) |
| Debian 13 | `sudo apt install ./lexcipher_<version>_amd64.deb` (or `arm64`) |
| Container | `docker pull ghcr.io/lexcipher-sec/lexcipher-openssl:<version>` |
| Other Linux (OpenSSL ≥ 3.5) | `lexcipher-<version>-linux-<arch>-<distro>.tar.gz` |

Every file has a SHA-256 in `SHA256SUMS` and a build provenance attestation:
`gh attestation verify <file> -R lexcipher-sec/lexcipher-openssl`.

Release builds only accept policies signed by the lexcipher-sec release key. To enforce
your own policies, build from source with your own anchor:
`LEXCIPHER_TRUST_ANCHORS=<file> cargo build --release` (`lexcipherctl anchor key.pem`
prints the line).

## Try it from source

Requires Linux, Rust 1.88+, and OpenSSL ≥ 3.5 with headers (`openssl-devel` /
`libssl-dev`). This uses a **development** build and the test-only signing key; it needs
no root and touches no system configuration.

```sh
export LEXCIPHER_TRUST_ANCHORS=$PWD/tests/keys/TEST-ONLY-anchors.hex
cargo build -p lexcipher-provider --features dev -p lexcipherctl

# YAML policy → signed policy.bin + an openssl.cnf that loads the provider
target/debug/lexcipherctl build examples/strict.yaml --out /tmp/policy.bin \
    --sign-key tests/keys/TEST-ONLY-policy-signing.pem
target/debug/lexcipherctl gen openssl-cnf examples/strict.yaml \
    --module $PWD/target/debug/liblexcipher_provider.so > /tmp/lexcipher.cnf

export OPENSSL_CONF=/tmp/lexcipher.cnf LEXCIPHER_TEST_POLICY_PATH=/tmp/policy.bin
echo hi | openssl dgst -sha256                                # allowed
echo hi | openssl dgst -md5                                   # denied
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048  # denied: strict requires 3072
```

Release builds have no test hooks: they read the policy only from `/etc/lexcipher/`, and
accept only policies signed by the keys compiled in at build time
(`LEXCIPHER_TRUST_ANCHORS`). On a host, `lexcipherctl apply` installs a policy, checks it
with a smoke test, and keeps the previous one for `lexcipherctl rollback`. After that,
`lexcipherctl scan --policy /etc/lexcipher/policy.bin --out plan.json` and
`sudo lexcipherctl guard apply plan.json` put the legacy-API guard on the programs that
need it (`sudo lexcipherctl guard rollback` removes it).

## Policies

Policies are YAML. [`examples/`](examples/) has three starting points:

- [`strict.yaml`](examples/strict.yaml): deny by default, TLS 1.2+, RSA ≥ 3072, PQC-ready groups.
- [`transitional.yaml`](examples/transitional.yaml): deny by default, with legacy interop kept in `audit` mode.
- [`dev.yaml`](examples/dev.yaml): allow by default, with a deny list; used by the test suite.

They are examples, not compliance claims: map each rule to the standard you follow.

## Testing

```sh
cargo test --workspace --features lexcipher-provider/dev,lexcipher-guard/dev
tests/all.sh                        # integration suites against the local OpenSSL
tests/integration/guard.sh          # legacy APIs and bypasses, with and without the guard
tests/integration/scan.sh           # lexcipherctl scan against the ground-truth corpus
tests/integration/guard-apply-root.sh  # guard apply / status / rollback over a staged root
tests/integration/guard-apply.sh    # the same on a real host (sudo, systemd, fapolicyd; throwaway VM only)
cargo +nightly fuzz run policy_bin  # libFuzzer on the policy.bin parser (needs cargo-fuzz)
tests/containers/run.sh el10        # EL10: default + FIPS backends, pkcs11, valgrind, apply
tests/containers/run.sh 3.6         # Wolfi with OpenSSL 3.6 (also: 4.0)
tests/k8s/run.sh                    # kind: which ways of mounting policy.bin in a non-root Pod pass
```

CI runs all of these on every pull request. `tests/k8s/run.sh` creates a kind cluster
(needs docker, kind and `NODE_IMAGE`). It checks that a policy baked into the image, mounted
from a `ConfigMap`/`Secret` with `subPath`, an `image` volume or a root-owned `hostPath`, loads
(also with an OpenShift-style arbitrary UID), and that a directory mount (symlink), a copy made by
a non-root init container, a user-owned `hostPath` and a `0666` mode are refused (fail closed).

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md). Please report vulnerabilities privately as
described in [SECURITY.md](SECURITY.md), not in public issues.

## License

[Apache-2.0](LICENSE)
