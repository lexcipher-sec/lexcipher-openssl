# Contributing

Thanks for helping. A few rules keep the provider safe to depend on.

## Ground rules

- **Fail closed.** Any new error path must refuse to load or refuse the operation, never
  fall back to allowing it.
- **No crypto of our own.** Algorithms stay in OpenSSL. We decide; we don't reimplement.
- **No hard-coded policy.** Every rule comes from the YAML policy.
- **`unsafe` is reviewed.** Every `unsafe` block needs a `// SAFETY:` comment (enforced by
  clippy). Every `extern "C"` entry point runs inside `ffi_guard`.

## Development

```sh
export LEXCIPHER_TRUST_ANCHORS=$PWD/tests/keys/TEST-ONLY-anchors.hex
cargo fmt --all
cargo clippy --workspace --all-targets --features lexcipher-provider/dev -- -D warnings
cargo test --workspace --features lexcipher-provider/dev
tests/all.sh
```

Building needs OpenSSL ≥ 3.5 headers. Behaviour that differs between OpenSSL lines should
be covered in the container suites (`tests/containers/run.sh el10|3.6|4.0`).

## Pull requests

- One logical change per PR, with tests. A change to what is enforced needs an
  integration test that shows both the allowed and the refused case.
- Use [Conventional Commits](https://www.conventionalcommits.org/) for PR titles
  (`feat(provider): …`, `fix(ctl): …`); PRs are squash-merged.
- CI must be green.

## Algorithm registry

`crates/lexcipher-format/registry/algorithms.tsv` is **append-only**: indices are part of
the `policy.bin` format. Add algorithms with `tools/openssl-inventory.sh` and
`tools/registry-sync.py`; never renumber or delete a line.
