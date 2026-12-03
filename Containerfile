# Release image: lexcipherctl, lexcipher-auditd and the provider, installed from the
# release RPMs (built by .github/workflows/release.yml).
#   docker run --rm -v "$PWD:/w" -w /w ghcr.io/lexcipher-sec/lexcipher-openssl validate policy.yaml
# To add the provider to another EL10 image:
#   COPY --from=ghcr.io/lexcipher-sec/lexcipher-openssl:<version> /usr/lib64/ossl-modules/lexcipher.so /usr/lib64/ossl-modules/
FROM docker.io/library/almalinux:10-minimal
ARG TARGETARCH
COPY dist/ /tmp/pkgs/
RUN case "$TARGETARCH" in amd64) a=x86_64 ;; arm64) a=aarch64 ;; *) exit 1 ;; esac \
 && microdnf -y install /tmp/pkgs/lexcipher-*."$a".rpm \
 && microdnf clean all && rm -rf /tmp/pkgs \
 && lexcipherctl validate /usr/share/doc/lexcipher/examples/strict.yaml
LABEL org.opencontainers.image.title="lexcipher-openssl" \
      org.opencontainers.image.description="OpenSSL 3 provider that enforces one signed crypto policy" \
      org.opencontainers.image.source="https://github.com/lexcipher-sec/lexcipher-openssl" \
      org.opencontainers.image.licenses="Apache-2.0"
ENTRYPOINT ["lexcipherctl"]
