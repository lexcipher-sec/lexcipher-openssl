# Security policy

lexcipher-openssl is a security control, so we treat any way around it as a vulnerability,
including:

- a denied algorithm, key size or TLS parameter that an application can still use;
- a policy that loads although it is unsigned, expired, rolled back or corrupted;
- a failure mode where OpenSSL keeps running without the provider (fail-open);
- memory-safety bugs in the provider.

## Reporting

Please **do not open a public issue.** Use GitHub's private vulnerability reporting:
**Security → Report a vulnerability** on this repository.

Include the OpenSSL version, the backend (`default` or `fips`), the policy (or a minimal
one), and the steps to reproduce. We aim to acknowledge reports within 3 working days.

## Supported versions

The project is pre-release. Fixes go to `main` only.
