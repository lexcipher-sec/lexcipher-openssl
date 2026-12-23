# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/). Until 1.0, the `policy.bin` format, the YAML
schema and the CLI may change in minor releases.

## [Unreleased]

### Added

- lexcipherctl: `apply` on Enterprise Linux reports the TLS suites OpenSSL really offers
  beyond or short of the profile's lists. crypto-policies builds suites from key exchange ×
  cipher × MAC, so the system can differ from the profile: allowing AES-128-CCM also
  enables `TLS_AES_128_CCM_SHA256` and the AES-256-CCM suites (OpenSSL's `AESCCM` covers
  both). `apply` asks `openssl ciphers -s` after the switch and names both sets; the
  platform suite checks it on a real EL10 apply. (#68)

### Fixed

- lexcipherctl: on Enterprise Linux, raw pkcs11 now stays off when the pkcs11-provider
  package's `openssl.d` file is put back, whatever order the directory lists its files in.
  OpenSSL reads `/etc/pki/tls/openssl.d/` unsorted, so the drop-in's `[pkcs11_sect]
  activate = 0` lost whenever the package file came later (seen on ubuntu-26.04 runners).
  `apply` also writes `/etc/crypto-policies/local.d/opensslcnf-lexcipher.config`, which
  crypto-policies appends to its OpenSSL back-end, read after `openssl.d/`; on live EL it
  now always runs `update-crypto-policies`, also for profiles without `tls:`. (#66)
- lexcipherctl: a `DHE-RSA-*` TLS 1.2 suite in the profile now reaches OpenSSL on EL. The
  crypto-policies module listed its key exchange as `DHE`, which the OpenSSL back-end
  ignores; it is now `DHE-RSA`. crypto-policies also drops every RSA-authenticated suite,
  ECDHE-RSA included, unless `DHE-RSA` is allowed: `gen pmod` / `apply` now warn for each
  ECDHE-RSA suite that stays off for that reason. (#68)
- lexcipher-guard: pyca/cryptography (and pyOpenSSL on top of it) imports again. Every
  version loads OpenSSL's `default` and `legacy` providers at import and aborts when a load
  fails, which the guard refused. An application load of `default` or `legacy` (by name or
  module path) is now answered with OpenSSL's built-in `null` provider, which offers no
  algorithms: the caller gets a valid handle, `default` / `legacy` stay inactive, nothing is
  left on the error queue, and the redirect is audited as `enforce_deny`. `fips` and every
  other name not on the allowlist are still refused. (#51)
- lexcipher-provider: programs with their own statically linked OpenSSL (rustup and the
  `cargo` / `rustc` it proxies, and cargo itself) no longer segfault when they read a
  lexcipher `OPENSSL_CONF`. Such a copy loaded the provider into its own core, and with a
  signed policy the provider's libcrypto calls bound partly to the executable's exported
  OpenSSL. The provider now checks, before any libcrypto call, that the core loading it is
  the libcrypto it links. In a foreign core it comes up inert: it serves no algorithms (so
  that OpenSSL fails closed, e.g. "library has no ciphers"), and the load is audited as
  `init_failed` with the reason. Build such tools with `OPENSSL_CONF` unset. (#47)

## [0.4.0] - 2026-12-23

### Security

- lexcipher-guard: a provider bypass is closed. The guard now ignores
  `OPENSSL_INIT_set_config_appname` and `OPENSSL_INIT_set_config_file_flags` (alongside
  `OPENSSL_INIT_set_config_filename`). Calling both with a non-default section name and
  flags that drop `CONF_MFLAGS_DEFAULT_SECTION` (as stock Debian/Ubuntu `node` v18 does
  with `"nodejs_conf"`, or setting `CONF_MFLAGS_NO_DSO`) skipped `openssl_conf` and fell
  back to OpenSSL's `default` provider. (#53)

### Known issues

- With the guard, pyca/cryptography (and pyOpenSSL, which uses it) stops at import: it loads
  OpenSSL's `default` provider and aborts when the guard refuses the load. Do not guard
  Python programs that import it until #51 is fixed.

### Performance

- Per-operation overhead of the wrapped operations (MAC, signature, cipher, key exchange,
  KDF) is lower, and it no longer grows with the number of threads. The facts recorded per
  operation context sat in one global `Mutex<HashMap>` with SipHash, taken two or three
  times per operation; they are now in 64 shards keyed by the context pointer with a plain
  pointer hash. The allow path of a decision no longer allocates (the profile name is only
  copied for a refusal message). HMAC-SHA-256 on 1 KiB with 8 threads: 20 % below the
  default provider before, on par after.

### Added

- `lexcipherctl scan [PATHS...]`: a read-only scan of ELF files for programs and
  libraries that bypass the provider: imports of deprecated low-level functions
  (`legacy_import`, table of 238 functions generated from OpenSSL 3.5's `libcrypto.num`
  by `tools/legacy-symbols.py`), a linked-in OpenSSL / BoringSSL / LibreSSL
  (`static_crypto`) and own provider loads (`loads_providers`). With `--policy` each
  finding gets the policy's decision and a suggested action (`block`, `guard`, `relink`,
  `audit`) from its package owner and systemd unit; `--out plan.json`, `--root DIR` for an
  image, `--fail-on` for CI gates. Tested against a ground-truth corpus
  (`tests/scan-corpus`) in CI on EL10 and Debian 13.
- `lexcipherctl guard plan | apply | status | rollback PLAN.json`: applies a scan plan per
  program. `block` writes one fapolicyd rules file, `guard` a systemd drop-in that
  preloads the guard into one unit, `relink` adds the guard to an unpackaged binary with
  patchelf (backup first; package files refused), `audit` does nothing. `--set
  PATH=ACTION` overrides an action, `--dry-run` shows the changes without root. A run is
  all or nothing, applying the same plan twice is a no-op, `status` exits 1 on drift and
  `rollback` restores every file and checks its hash. State in
  `/var/lib/lexcipher/guard/state.json`. Tested in CI on an Ubuntu 24.04 host (systemd,
  fapolicyd, patchelf) and over a staged root on EL10.

- PKCS#11 token keys under the policy: the provider can be loaded a second time with
  `hsm = hsm:pkcs11` (provider name `lexcipher-pkcs11`). It loads pkcs11-provider into its
  own inner library context (OpenSSL >= 3.2) and wraps its signature, asym-cipher,
  key-exchange, KEM, keymgmt and store operations, so key size, padding, digest and curve
  rules apply to keys that never leave the token. Token digests and RNG are never
  exported; `pkcs11-module-block-operations = digest` and `load-behavior = early` are
  always set.
- `lexcipherctl gen` / `apply`: `--pkcs11 [--pkcs11-module P] [--pkcs11-init-args S]
  [--pkcs11-pin-file P]` writes the `lexcipher-pkcs11` section (PIN as `file:`).
- `LEXCIPHERCTL_OPENSSL_CONF`: lets `lexcipherctl build --sign-key 'pkcs11:…'` and
  `anchor` use a policy-signing key held in a token.
- Audit events raised for token keys carry `"prov":"lexcipher-pkcs11"`.
- [docs/pkcs11.md](docs/pkcs11.md): how token keys are policed, the options, Enterprise Linux
  (package file takeover, rollback), limits and what the tests cover.
- `tests/integration/hsm.sh` (SoftHSM, Kryoptic, NSS softokn × keys / TLS / system) and a
  9-job CI matrix.

- `--pkcs11-quirks Q` (writes `pkcs11-module-quirks = Q`), e.g. `no-deinit` for SoftHSM
  builds that crash when pkcs11-provider finalizes them (Debian 13). A line break in any
  `--pkcs11-*` value is refused: each value becomes one configuration line.
- `--pkcs11-assume-fips` (writes `pkcs11-module-assume-fips = true`): with the `fips`
  backend, `default_properties` carries `fips=yes`, which hides every token operation
  unless the admin states the token is FIPS-validated. `gen` warns when it is missing.
- `hsm.sh edge` (3 more CI jobs): threads, fork, recycled and concurrent library
  contexts, sticky token sessions, empty / 8 MiB messages, section order, audit mode,
  table denies, default deny (`strict`), fips backend.

- `hsm.sh rules` (ECDH curves, RSA decryption size, token keygen curve / exponent / max
  size, EdDSA), `hsm.sh platform` (`apply --pkcs11` on a real EL system next to the
  pkcs11-provider package, lexcipher-auditd, valgrind) and the token suites on Debian 13.
- `crypto.dh.keygen` / `crypto.dh.keyexch` (`min_bits`, optional `max_bits`, `mode`):
  finite-field DH key size, outside TLS as well. The provider checks the size of `p` on
  every generated DH / DHX key or parameter set (the key is dropped when refused) and at
  `derive` (so keys made elsewhere are covered); the guard checks `DH_generate_key`,
  `DH_generate_parameters_ex` and `DH_compute_key(_padded)`. `max_bits` bounds the cost
  of parameters a peer sends. `lexcipherctl build` rejects a `tls.groups` `ffdhe*` group
  that an enforced DH rule refuses, and `inspect` prints the rules.
- Examples: `rsa.verify.max_bits: 16384` (peer keys), `dh` rules in `dev` and
  `transitional`.

### Deprecated

- `lexcipherctl guard enable` (the global `/etc/ld.so.preload` entry): still works and prints a
  warning pointing to `scan` + `guard apply`; `guard disable` removes it. `guard status` labels it
  `global preload (deprecated)`.

### Fixed

- lexcipher-provider: a digest the table denies (MD5 in most profiles) is now exported and
  refused when it is used (`update`, `final`, `squeeze`; the one-shot `digest` entry is
  removed), instead of being left out of the algorithm table. CPython on RHEL / AlmaLinux
  has no builtin `_md5` and creates an empty MD5 at `import hashlib`; when that fetch failed,
  `hashlib.md5` disappeared and Django 4.2 / 5.2 failed at import even though they never
  hash with MD5. Hashing with a denied digest still fails, with an `enforce_deny` audit
  event (rule `table`). `openssl list -digest-algorithms` now shows denied digests under
  lexcipher. Other algorithm classes are unchanged. (#52)
- lexcipher-guard on Debian / Ubuntu: their libcrypto calls its own exported functions
  through the PLT, so the guard also caught libcrypto calling itself. Loading the
  provider spun forever (its inner library context was seeded with the lexcipher
  configuration, which loaded the provider into it again, and so on), and the guard
  refused the `default` provider it loads to check the policy signature, so every
  legacy API was disabled. Hooks reached while the guard is doing its own work, or
  while a provider builds its own context, now forward unchanged. New CI job: the guard
  suite on Debian 13.

- EL: the drop-in's `[pkcs11_sect] activate = 0` did not reliably switch off raw pkcs11.
  OpenSSL reads `/etc/pki/tls/openssl.d/` in directory order, not sorted, so when the
  pkcs11-provider package's `pkcs11-provider.conf` was read after `lexcipher.conf`, raw
  pkcs11 stayed active and token keys bypassed the policy. `apply` now takes that file over
  while it exists (original kept as `.prev`, never deleted). After installing, it fails
  and rolls back if raw pkcs11 is still active in the system configuration.

- `rollback` could re-activate raw pkcs11: it swaps every managed file with its `.prev`,
  and the package file's `.prev` is the package original when the file was reverted
  between two applies or the package arrived after the older epoch. Rollback now keeps
  the package file taken over and, on a live EL system, checks that raw pkcs11 is off.

- A failed `apply` left the rejected policy and config in `.prev`, so the next `rollback`
  installed exactly what had just failed its checks. A failed apply now puts the backups
  back as they were.

- Signature `digest_sign_update` / `digest_verify_update` (and the 3.4+ message
  updates) are checked against the policy, not only `final`. A token starts its PKCS#11
  operation on the first update; refusing only at `final` left it active in the token
  session, and the next, allowed, signature with that key failed.

### Changed

- **Breaking: `policy.bin` format v4** (same length; `dh` takes 32 of the 64 reserved
  bytes). A v3 runtime refuses a v4 policy and a v4 runtime refuses v3, so a new DH rule
  is never silently ignored. Rebuild policies with this `lexcipherctl`; `apply` still reads
  the epoch of an installed v2 / v3 policy for anti-rollback. The YAML `schema_version`
  stays 1 (`dh` is optional).
  lexcipher-java 0.1.0-alpha.5 reads only v3: hosts that use both need the lexcipher-java
  release that reads v4.

- **lexcipher-guard no longer allows raw `pkcs11`**: loading it from code, by module path,
  or activating it through a configuration the application loads is refused like
  `default`. Token keys go through `lexcipher-pkcs11`; a host that needs raw pkcs11 lists
  `pkcs11` in `/etc/lexcipher/providers.allow`.
- The EL drop-in now sets `activate = 0` in `[pkcs11_sect]`: the pkcs11-provider package
  activates raw pkcs11 by default, which let token keys bypass the policy.

- Dependencies: `object` 0.41 (the ELF reader behind `lexcipherctl scan`; `Dyn::tag` now
  returns `DynamicTag`), `libc` 0.2.192, and GitHub Actions updates.
### Tests

- HSM edge suite: the parallel-processes check keeps the error of a failing process and
  shows it, and a failure in the first 24 processes is judged on 72 more with and without
  lexcipher before it counts. One SoftHSM failure in 24 failed CI about once in eight runs
  without showing why.

## [0.3.1] - 2026-12-09

### Added

- `lexcipherctl check-load [policy.bin]`: runs the release provider's exact file-loader
  checks (`O_NOFOLLOW`, regular file, root owner, not group/world writable), framing,
  signature verification against the compiled-in trust anchors, and semantic checks, and
  prints the exact refusal reason. Uses anonymous pipes (no temporary files), so it works
  inside `readOnlyRootFilesystem: true` Kubernetes Pods.
- Provider / guard `init_failed` events are now sent to `lexcipher-auditd` (with
  `decision: "init_failed"` and the loader's `reason`), without adding stderr output in
  release builds.

### Security

- `serde_json` 1.0.157 (RUSTSEC-2026-0649, RUSTSEC-2026-0650, RUSTSEC-2026-0659), and `serde`
  1.0.230 (1.0.229 was yanked).

### Changed

- `sha2` 0.11 (`lexcipher-auditd` hash chain; same SHA-256 output, so existing logs still
  verify).
- CI and release workflows: `actions/checkout` v7, `actions/attest-build-provenance` v4,
  AlmaLinux images pinned by digest. The Wolfi test image is pulled from Docker Hub
  (`chainguard/wolfi-base`), and its packages come from `packages.wolfi.dev`.

## [0.3.0] - 2026-12-05

### Changed

- **Breaking: `policy.bin` format v3** (`PAYLOAD_LEN = 1600`, adding `x509.chain_signature`
  and `crypto.ec.{sign,verify}.digests`). The v3 runtime refuses v2 policies (fail closed);
  rebuild and re-sign every policy with this `lexcipherctl`.
  - **Upgrade order:** build the v3 policy, upgrade the package, then run
    `lexcipherctl apply` straight away (a plain `dnf upgrade` on a host with a v2 policy
    fails closed until a v3 policy is applied). Alternatively, apply a v3 policy with
    `--root` into the image before rolling it out. `lexcipherctl apply`, `status` and
    `inspect` read an installed v2 header for epoch anti-rollback during the upgrade, and
    `lexcipherctl rollback` refuses to restore an unsupported v2 `.prev` policy.
  - **`lexcipher-java`:** reads v2 only until it moves to this release. Do not point Java
    and OpenSSL at the same v3 `policy.bin` before then.

### Added

- **Certificate-chain signature digest rule (`x509.chain_signature`):** restricts digests
  used to sign certificates in verified chains (`audit` or `enforce`) without restricting
  TLS handshake signatures (`tls.signature_algorithms`) or general digest use. Enforced by
  `lexcipher-guard` (`X509_verify_cert`); excludes the trust anchor (RFC 5280 §6.1) and
  digestless signature algorithms (`ED25519`, `ED448`, `ML-DSA-*`, `SLH-DSA-*`).
- **EC signature digest rules (`crypto.ec.sign.digests` and `crypto.ec.verify.digests`):**
  parity with `crypto.rsa.{sign,verify}.digests`, enforced by `lexcipher-provider` across
  both standalone `ECDSA` and composite `ECDSA-*` signature algorithms.
- Tests: `tests/k8s/run.sh` checks on a kind cluster which ways of delivering
  `policy.bin` to a Pod pass the loader checks (image, `ConfigMap`/`Secret` with `subPath`,
  `image` volume, `hostPath`, OpenShift-style arbitrary UID) and which are refused.

## [0.2.1] - 2026-12-04

### Added

- Fuzzing: a libFuzzer target (`fuzz/policy_bin`) for the `policy.bin` parser, the
  semantic checks and every rule evaluator. It runs on pull requests that touch the
  format crate, and longer every week.

### Fixed

- Guard: a program that loads an OpenSSL configuration file no longer aborts on a host
  where OpenSSL's configuration doesn't load lexcipher. The check now only runs where
  lexcipher governs the library context.
- Provider: `version` / `buildinfo` provider parameters reported `0.1.0`; they now come
  from the crate version.

## [0.2.0] - 2026-12-04

### Added

- **Legacy-API guard** (`liblexcipher_guard.so`, new crate `lexcipher-guard`). OpenSSL 3
  still runs its deprecated low-level APIs inside libcrypto, outside every provider, so
  `MD5_Init`, `HMAC_Init_ex` with a short key, `AES_set_encrypt_key(…, 128, …)` or
  `RSA_generate_key_ex(…, 2048, …)` worked even under a deny policy (and under the stock
  FIPS provider). The guard is preloaded through `/etc/ld.so.preload` and:
  - applies the policy to the legacy digest, HMAC, symmetric key-setup, RSA, EC
    (ECDSA / ECDH), DSA and DH functions, with the same table modes and RSA / EC / HMAC
    rules as the provider and the same audit events;
  - refuses `OSSL_PROVIDER_load` / `try_load` / `_ex` of `default`, `legacy`, `fips` or any
    provider outside an allowlist (extendable in `/etc/lexcipher/providers.allow`), plus
    `OSSL_PROVIDER_add_builtin` and `OSSL_PROVIDER_set_default_search_path`;
  - pins `OPENSSL_CONF` to `/etc/lexcipher/openssl.cnf`, ignores `OPENSSL_MODULES`,
    `OPENSSL_ENGINES`, `OPENSSL_INIT_NO_LOAD_CONFIG` and init-time config file overrides,
    loads the lexcipher configuration into every new `OSSL_LIB_CTX`, and stops the process
    if an application-loaded configuration activates `default`, `legacy` or `fips`;
  - interposes `dlsym`, so `dlopen` + `dlsym` callers (Python `ctypes`, JNI) get the
    guarded functions;
  - refuses `ENGINE_by_id`;
  - verifies `policy.bin` itself against the compiled-in trust anchors and fails closed
    without a valid policy. It does not link libcrypto.
- `lexcipherctl guard enable|disable|status`: manages the guard's `/etc/ld.so.preload`
  entry atomically; `enable` requires an installed policy.
- `lexcipherctl validate` / `build` warn about denials that are known to break common
  software: `AES-256-CBC` (OpenSSL's TLS session-ticket encryption), `SHA1` (tools that
  use SHA-1 as an identifier, such as apk-tools 2.x) and `SHA2-224` (for example pip).
- `tests/integration/guard.sh`: a C program and Python checks for every legacy path and
  bypass, run with and without the guard, in CI on EL10 and Wolfi (OpenSSL 3.6, 4.0).

### Changed

- Packages and tarballs ship `liblexcipher_guard.so` (`/usr/lib/lexcipher/`). It stays
  off until `lexcipherctl guard enable`.
- `tools/check-release-so.sh` also checks the guard (no test hooks, no TEST-ONLY anchor,
  no libcrypto dependency).

### Known limitations

- The guard can't reach statically linked OpenSSL copies (for example Python builds or
  wheels that bundle OpenSSL), programs with their own crypto code, or code that
  deliberately unhooks it from inside the process. `dlvsym` lookups are not interposed.
- Low-level key setup (`AES_set_encrypt_key`, …) only knows the cipher family and key
  size, not the mode: it is allowed when any mode of that family and size is allowed.

## [0.1.0] - 2026-12-03

First public pre-release.

### Added

- **Provider** (`lexcipher.so`): an OpenSSL 3 provider that wraps the `default` or
  `fips` provider in an inner library context and enforces a signed policy.
  - Table-level allow / deny / audit for digests, ciphers, MACs, KDFs, RNGs, key
    management, key exchange, signatures, asymmetric ciphers, KEMs and symmetric key
    management. Denied algorithms can't be fetched.
  - Operation-level rules: RSA key size, public exponent, padding and digest; EC curves
    for keygen, sign, verify and key exchange; PBKDF2 iterations, salt and digest; HMAC
    digest size and key length. Each rule is `enforce` or `audit`.
  - TLS capability filtering: TLS groups and signature algorithms that the policy
    doesn't allow are not offered to libssl.
  - Fail closed: a missing, unsigned, expired, corrupted or rolled-back policy stops the
    provider from loading, and a guard provider prevents a silent fallback to `default`.
  - Signed policies: ECDSA P-384 / SHA-384, verified against trust anchors compiled in at
    build time.
  - Audit events, sent as JSON datagrams to `/run/lexcipher/audit.sock`.
- **`lexcipherctl`**: `validate`, `build` (with signing), `verify`, `inspect`, `anchor`,
  `registry list|check`, `gen openssl-cnf|el-dropin|pmod` (OpenSSL and crypto-policies
  configuration from the same policy), and `apply` / `rollback` / `status` (anti-rollback
  epochs, smoke test before switching).
- **`lexcipher-auditd`**: an audit collector with kernel-verified sender credentials, a
  hash-chained tamper-evident log (`verify`), and Prometheus textfile metrics.
- **Policy format** (`policy.bin` v2) and an append-only algorithm registry that covers
  OpenSSL 3.5, 3.6 and 4.0.
- Example policies: `strict`, `transitional`, `dev`.
- Tests:
  - integration suites (core, policies, auditd);
  - EL10 containers: default and FIPS backends, pkcs11-provider coexistence, valgrind, `apply`;
  - Wolfi containers: OpenSSL 3.6 and 4.0.
- Packages: RPM (EL10) and DEB (Debian 13) for amd64 and arm64, binary tarballs, and a
  multi-arch container image on GHCR. All come with build provenance attestations.

### Known limitations

- TLS cipher-suite lists are enforced by the generated libssl configuration, not by
  the provider; an application that sets its own list can still pick any suite whose
  algorithms the policy allows. Algorithm-level denies (for example MD5, SHA-1 signatures
  or RSA-1024) can't be bypassed this way.
- Keys held in a PKCS#11 token (through pkcs11-provider) are used by the token itself,
  so not every operation-level rule applies to them. `tests/integration/pkcs11.sh`
  reports these as known gaps.

[Unreleased]: https://github.com/lexcipher-sec/lexcipher-openssl/compare/v0.4.0...HEAD
[0.4.0]: https://github.com/lexcipher-sec/lexcipher-openssl/compare/v0.3.1...v0.4.0
[0.3.1]: https://github.com/lexcipher-sec/lexcipher-openssl/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/lexcipher-sec/lexcipher-openssl/compare/v0.2.1...v0.3.0
[0.2.1]: https://github.com/lexcipher-sec/lexcipher-openssl/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/lexcipher-sec/lexcipher-openssl/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/lexcipher-sec/lexcipher-openssl/releases/tag/v0.1.0
