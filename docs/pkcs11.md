# Keys in a PKCS#11 token

Keys held in a hardware or software token (an HSM, a smart card, SoftHSM, Kryoptic,
NSS softokn) are used by OpenSSL through [pkcs11-provider](https://github.com/latchset/pkcs11-provider).
On its own, pkcs11-provider performs every operation with a token key without asking
anybody: the size of the key, the padding and the digest are whatever the application
requested. lexcipher puts those operations under the same policy as software keys.

## How it works

The lexcipher module is loaded a second time, with `hsm = hsm:pkcs11`. This second load
reports itself as the provider **`lexcipher-pkcs11`**:

- it loads pkcs11-provider into a private library context, so no application can reach
  pkcs11-provider directly through it;
- it exposes the token's signature, asymmetric cipher, key exchange, key management and
  store operations, each wrapped by the same checks as software keys (key size, exponent,
  padding, digest, curve, the algorithm tables);
- it never exposes digests or random numbers: those stay with the main `lexcipher` load;
- `pkcs11-module-load-behavior = early` and `pkcs11-module-block-operations = digest` are
  always set, whatever the configuration says.

Raw pkcs11-provider must not be active next to it, because its token-key operations would
bypass the policy. `lexcipher-guard` refuses to load it (by name, module path or
configuration) unless `pkcs11` is listed in `/etc/lexcipher/providers.allow`.

Signature updates are checked, not only the final call: a token starts its PKCS#11
operation on the first update, and refusing it only at the end would leave that operation
active in the token.

## Configuration

```sh
lexcipherctl gen openssl-cnf profile.yaml --pkcs11 \
    --pkcs11-module /usr/lib64/pkcs11/libsofthsm2.so \
    --pkcs11-pin-file /etc/lexcipher/token.pin
```

| Option | Writes | |
|---|---|---|
| `--pkcs11` | the `lexcipher-pkcs11` section | implied by any option below |
| `--pkcs11-module P` | `pkcs11-module-path = P` | the token's PKCS#11 module; default: p11-kit's proxy |
| `--pkcs11-init-args S` | `pkcs11-module-init-args = S` | module-specific, e.g. NSS softokn's `configDir=…` |
| `--pkcs11-pin-file P` | `pkcs11-module-token-pin = file:P` | the PIN is never written into the configuration |
| `--pkcs11-assume-fips` | `pkcs11-module-assume-fips = true` | needed with `backend: fips`, see below |
| `--pkcs11-quirks Q` | `pkcs11-module-quirks = Q` | pkcs11-provider quirks, e.g. `no-deinit` |

Each value becomes one configuration line; a value containing a line break is refused.

The same options work with `lexcipherctl apply` and `gen el-dropin`.

### FIPS backend

With `backend: fips`, `default_properties` contains `fips=yes`, which hides every
operation of a provider that does not claim FIPS. Token keys then become unreachable
(fail closed), and `lexcipherctl gen` warns. `--pkcs11-assume-fips` states that the token
is FIPS-validated; only use it when that is true.

### SoftHSM on Debian

Debian 13's SoftHSM crashes when pkcs11-provider finalizes it, with or without lexcipher.
Use `--pkcs11-quirks no-deinit`.

## Enterprise Linux

The pkcs11-provider package installs `/etc/pki/tls/openssl.d/pkcs11-provider.conf`, which
activates raw pkcs11 for every OpenSSL program. OpenSSL reads `openssl.d/` in directory
order, not sorted, so a setting in lexcipher's own drop-in cannot reliably override it.
`lexcipherctl apply` therefore:

- **takes the package file over** while it exists: it writes a version that keeps
  `[pkcs11_sect]` inactive (and blocks its digests) and keeps the package's original as
  `pkcs11-provider.conf.prev`. The package ships the file as `%config(noreplace)`, so an
  upgrade keeps lexcipher's version;
- **checks after installing** that `openssl list -providers` no longer shows
  `PKCS#11 Provider`. If something else re-activates it (another drop-in, under any
  section name), the apply fails and everything is rolled back.

`lexcipherctl rollback` returns to the previous policy but keeps the package file taken
over: putting the original back would re-activate raw pkcs11. On a live system it runs the
same raw-pkcs11 check afterwards and reports a failure.

A failed `apply` restores the installed files and their backups as they were, so a later
`rollback` still returns to the policy before the installed one.

## Audit

Events raised for token keys carry `"prov":"lexcipher-pkcs11"`; events for software keys
do not.

## Limits

- **Library contexts.** Each library context that loads the pkcs11 configuration uses
  slots shared by the whole process. About 7 such contexts can be active at the same time;
  beyond that, loading fails closed (no token operations, never a bypass).
- **Early load.** Every process that reads the configuration initialises the token at
  start-up, which is what pkcs11-provider needs to serve keys reliably.
- **pkcs11-provider 1.0.** `openssl pkeyutl` cannot use OAEP with a token key, and some
  tokens cannot sign an empty message. These are pkcs11-provider limitations; lexcipher
  neither hides nor adds failures there.
- Signing policies with a key in a token: set `LEXCIPHERCTL_OPENSSL_CONF` to a
  configuration that loads the token, then `lexcipherctl build --sign-key 'pkcs11:…'`.

## Tested

`tests/integration/hsm.sh <token> <suite>` runs in CI for SoftHSM, Kryoptic and NSS
softokn on EL10, and for SoftHSM and NSS on Debian 13:

| Suite | Covers |
|---|---|
| `keys` | RSA and EC token keys: allowed and refused signatures, decryption, key exchange, key generation |
| `tls` | TLS servers and clients with token keys, mutual TLS, weak keys refused in the handshake |
| `system` | the guard, raw pkcs11 refused, configurations that try to bring it back |
| `edge` | threads, fork, library-context cycles, parallel processes, large and empty messages, configuration shapes, other policies, FIPS backend |
| `rules` | rule tables (ECDH curves, RSA decryption size, key generation parameters) |
| `platform` | `apply --pkcs11` on a real EL system next to the package: takeover, drift, rollback, a third-party drop-in, auditd, valgrind |
