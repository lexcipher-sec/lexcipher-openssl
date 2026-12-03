# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/). Until 1.0, the `policy.bin` format, the YAML
schema and the CLI may change in minor releases.

## [Unreleased]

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

[Unreleased]: https://github.com/lexcipher-sec/lexcipher-openssl/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/lexcipher-sec/lexcipher-openssl/releases/tag/v0.1.0
