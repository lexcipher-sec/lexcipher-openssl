# Release image: lexcipherctl, lexcipher-auditd and the provider, installed from the
# release RPMs (built by .github/workflows/release.yml).
#   docker run --rm -v "$PWD:/w" -w /w ghcr.io/lexcipher-sec/lexcipher-openssl validate policy.yaml
# To add the provider to another EL10 image:
#   COPY --from=ghcr.io/lexcipher-sec/lexcipher-openssl:<version> /usr/lib64/ossl-modules/lexcipher.so /usr/lib64/ossl-modules/
#   COPY --from=ghcr.io/lexcipher-sec/lexcipher-openssl:<version> /usr/lib/lexcipher/ /usr/lib/lexcipher/
# then install a signed policy and run `lexcipherctl guard enable` in that image.
FROM docker.io/library/almalinux:10-minimal@sha256:61a5d87b6ef31f1db8ac1a6f24fe99bc90e93ecc1234c56a61fc5caf980d8a3b
ARG TARGETARCH
COPY dist/ /tmp/pkgs/
RUN case "$TARGETARCH" in amd64) a=x86_64 ;; arm64) a=aarch64 ;; *) exit 1 ;; esac \
 && rpm -q openssl-libs \
 && rpm -ivh /tmp/pkgs/lexcipher-*."$a".rpm && rm -rf /tmp/pkgs \
 && lexcipherctl validate /usr/share/doc/lexcipher/examples/strict.yaml \
 && test -f /usr/lib/lexcipher/liblexcipher_guard.so
LABEL org.opencontainers.image.title="lexcipher-openssl" \
      org.opencontainers.image.description="OpenSSL 3 provider that enforces one signed crypto policy" \
      org.opencontainers.image.source="https://github.com/lexcipher-sec/lexcipher-openssl" \
      org.opencontainers.image.licenses="Apache-2.0"
ENTRYPOINT ["lexcipherctl"]
