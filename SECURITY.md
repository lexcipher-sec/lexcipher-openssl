# Security policy

lexcipher-openssl is a security control, so we treat any way around it as a vulnerability,
including:

- a denied algorithm, key size or TLS parameter that an application can still use;
- a policy that loads although it is unsigned, expired, rolled back or corrupted;
- a failure mode where OpenSSL keeps running without the provider (fail-open);
- a legacy OpenSSL API or a provider / configuration bypass that the guard
  (`liblexcipher_guard.so`) is documented to cover but doesn't;
- memory-safety bugs in the provider or the guard.

## Reporting

Please **do not open a public issue.** Use GitHub's private vulnerability reporting:
<https://github.com/lexcipher-sec/lexcipher-openssl/security/advisories/new>
(**Security → Report a vulnerability** on this repository).

Include the OpenSSL version, the backend (`default` or `fips`), the policy (or a minimal
one), and the steps to reproduce. We aim to acknowledge reports within 3 working days
and to agree on a disclosure date with you. Fixed issues are published as
[GitHub security advisories](https://github.com/lexcipher-sec/lexcipher-openssl/security/advisories)
and noted in the [changelog](CHANGELOG.md).

## Supported versions

The project is pre-release. Fixes go to `main` and the next
[release](https://github.com/lexcipher-sec/lexcipher-openssl/releases); only the latest
release is supported.
