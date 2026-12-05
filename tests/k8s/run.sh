#!/usr/bin/env bash
# Kubernetes (kind): which ways of delivering /etc/lexcipher/policy.bin pass the loader's checks
# (O_NOFOLLOW, regular file, owner root, not group/world writable) in a non-root Pod.
#
#   tests/k8s/run.sh            CI only: creates a kind cluster, needs docker, kind and kubectl.
#
# The provider is built in AlmaLinux 10 (the Pod's OpenSSL 3.5) WITHOUT the dev features: the
# release loader, with real owner checks and the fixed path, but the TEST-ONLY anchor. It is
# never shipped.
set -euo pipefail
cd "$(dirname "$0")/../.."
W=target/k8s
CLUSTER=${CLUSTER:-lexcipher-k8s}
NODE_IMAGE=${NODE_IMAGE:?kindest/node image}
IMG=localhost/lexcipher-openssl-k8s-test:1
IMG_POLICY=localhost/lexcipher-policy-artifact:1
IMG_BAKED=localhost/lexcipher-openssl-k8s-test-baked:1
rm -rf "$W" && mkdir -p "$W/ctx"

# --- artifacts ------------------------------------------------------------------------------
docker run --rm -v "$PWD:/src" -w /src \
  -e CARGO_TARGET_DIR=/src/$W/build -e CARGO_TERM_COLOR=never \
  -e LEXCIPHER_TRUST_ANCHORS=/src/tests/keys/TEST-ONLY-anchors.hex \
  docker.io/library/almalinux:10 bash -euc "
    # openssl CLI: lexcipherctl signs the policy with it (sign.rs).
    dnf -y -q install gcc openssl openssl-devel pkgconf-pkg-config rust cargo >/dev/null
    cargo build -q --release -p lexcipher-provider -p lexcipherctl
    $W/build/release/lexcipherctl build examples/dev.yaml --out $W/ctx/policy.bin \
      --sign-key tests/keys/TEST-ONLY-policy-signing.pem >/dev/null
    chown -R $(id -u):$(id -g) $W"
cp "$W/build/release/liblexcipher_provider.so" "$W/ctx/lexcipher.so"
cp "$W/build/release/lexcipherctl" "$W/ctx/lexcipherctl"
cat > "$W/ctx/openssl.cnf" <<'CNF'
# What `lexcipherctl gen openssl` produces for a default-backend profile.
openssl_conf = openssl_init
config_diagnostics = 1

[openssl_init]
providers = provider_sect
alg_section = evp_properties

[evp_properties]
default_properties = ?provider=lexcipher

[provider_sect]
lexcipher = lexcipher_sect
lexcipher_guard = lexcipher_guard_sect

[lexcipher_sect]
module = /usr/lib64/ossl-modules/lexcipher.so
backend = backend:default
activate = 1

[lexcipher_guard_sect]
identity = null
activate = 1
CNF
cat > "$W/ctx/Dockerfile" <<'DF'
FROM docker.io/library/almalinux:10-minimal
RUN microdnf -y install openssl && microdnf clean all
COPY --chown=0:0 --chmod=0755 lexcipher.so /usr/lib64/ossl-modules/lexcipher.so
COPY --chown=0:0 --chmod=0755 lexcipherctl /usr/bin/lexcipherctl
COPY --chown=0:0 --chmod=0644 openssl.cnf /usr/share/lexcipher/openssl.cnf
ENV OPENSSL_CONF=/usr/share/lexcipher/openssl.cnf
USER 1001
DF
docker build -q -t "$IMG" "$W/ctx" >/dev/null
# The recommended pattern: the policy in the image, root-owned, 0644.
printf 'FROM %s\nUSER 0\nCOPY --chown=0:0 --chmod=0644 policy.bin /etc/lexcipher/policy.bin\nUSER 1001\n' "$IMG" \
  > "$W/ctx/Dockerfile.baked"
docker build -q -t "$IMG_BAKED" -f "$W/ctx/Dockerfile.baked" "$W/ctx" >/dev/null
# An OCI image that holds only the policy, for an `image` volume.
printf 'FROM scratch\nCOPY --chown=0:0 --chmod=0644 policy.bin /policy.bin\n' > "$W/ctx/Dockerfile.artifact"
docker build -q -t "$IMG_POLICY" -f "$W/ctx/Dockerfile.artifact" "$W/ctx" >/dev/null

# --- cluster --------------------------------------------------------------------------------
cat > "$W/kind.yaml" <<'KIND'
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
featureGates: { ImageVolume: true }
KIND
kind create cluster --name "$CLUSTER" --image "$NODE_IMAGE" --config "$W/kind.yaml" --wait 120s
trap 'kind delete cluster --name "$CLUSTER" >/dev/null 2>&1 || true' EXIT
kind load docker-image --name "$CLUSTER" "$IMG" "$IMG_BAKED" "$IMG_POLICY"
# hostPath sources on the node: as `lexcipherctl apply` installs it (root, 0644), and owned by 1001.
NODE=$CLUSTER-control-plane
docker exec "$NODE" mkdir -p /srv/lexcipher/root /srv/lexcipher/user
docker cp "$W/ctx/policy.bin" "$NODE:/srv/lexcipher/root/policy.bin"
docker cp "$W/ctx/policy.bin" "$NODE:/srv/lexcipher/user/policy.bin"
docker exec "$NODE" sh -c 'chown 0:0 /srv/lexcipher/root/policy.bin && chmod 0644 /srv/lexcipher/root/policy.bin && chown 1001:1001 /srv/lexcipher/user/policy.bin && chmod 0644 /srv/lexcipher/user/policy.bin'
kubectl create configmap lexcipher-policy --from-file=policy.bin="$W/ctx/policy.bin"
kubectl create secret generic lexcipher-policy --from-file=policy.bin="$W/ctx/policy.bin"

# SHA-256 must work and MD5 must be denied: the policy is loaded and enforced. If the provider
# refuses to start, the guard keeps `default` from loading and SHA-256 fails too.
# `lexcipherctl check-load` runs the exact same loader and anchor checks as the provider and
# prints the refusal reason when the file is rejected.
PROBE='["sh", "-c", "lexcipherctl check-load || true; echo hi | openssl dgst -sha256 && ! (echo hi | openssl dgst -md5 >/dev/null 2>&1) && echo POLICY-ENFORCED"]'

# pod <name> <image> <extra pod-spec YAML (indented 2)> <extra container YAML (indented 6)> [extra securityContext fields]
# RUN_AS=<uid> pod ... runs the Pod as another UID (default 1001).
pod() {
  cat <<YAML | kubectl apply -f - >/dev/null || echo "  !!  $1: rejected by the API server"
apiVersion: v1
kind: Pod
metadata: { name: $1 }
spec:
  restartPolicy: Never
  securityContext: { runAsNonRoot: true, runAsUser: ${RUN_AS:-1001}, ${5:-} seccompProfile: { type: RuntimeDefault } }
$3
  containers:
    - name: app
      image: $2
      imagePullPolicy: Never
      command: $PROBE
      securityContext: { allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: { drop: [ALL] } }
$4
YAML
}

fail=0
# expect <name> <Succeeded|Failed> <expected text in the output>...
expect() {
  local phase="" i
  for i in $(seq 1 90); do
    phase=$(kubectl get pod "$1" -o jsonpath='{.status.phase}' 2>/dev/null || true)
    case "$phase" in Succeeded|Failed) break ;; esac
    sleep 2
  done
  local out; out=$(kubectl logs "$1" 2>&1 || true)
  local name=$1 want=$2 t good=1; shift 2
  [ "$phase" = "$want" ] || good=0
  for t in "$@"; do grep -qF -- "$t" <<<"$out" || good=0; done
  if [ $good = 1 ]; then
    printf '  ok  %-26s %-9s %s\n' "$name" "$phase" "$(grep -m1 '/etc/lexcipher/policy.bin' <<<"$out")"
  else
    printf '  XX  %-26s %-9s expected %s with: %s\n' "$name" "$phase" "$want" "$*"
    sed 's/^/        /' <<<"$out" | head -12
    kubectl describe pod "$name" | tail -8 | sed 's/^/        /'
    fail=1
  fi
}

# 1. Policy in the image (recommended).
pod baked "$IMG_BAKED" "" ""
# 2. ConfigMap with subPath, read-only, 0444.
pod configmap-subpath "$IMG" "  volumes: [{ name: p, configMap: { name: lexcipher-policy, defaultMode: 0444 } }]" \
  "      volumeMounts: [{ name: p, mountPath: /etc/lexcipher/policy.bin, subPath: policy.bin, readOnly: true }]"
# 3. Secret with subPath and fsGroup (group read only, never write).
pod secret-subpath-fsgroup "$IMG" "  volumes: [{ name: p, secret: { secretName: lexcipher-policy, defaultMode: 0444 } }]" \
  "      volumeMounts: [{ name: p, mountPath: /etc/lexcipher/policy.bin, subPath: policy.bin, readOnly: true }]" \
  "fsGroup: 2000,"
# 4. ConfigMap mounted as a directory: policy.bin is a symlink into ..data/.
pod configmap-directory "$IMG" "  volumes: [{ name: p, configMap: { name: lexcipher-policy, defaultMode: 0444 } }]" \
  "      volumeMounts: [{ name: p, mountPath: /etc/lexcipher, readOnly: true }]"
# 5. A non-root init container copies the policy into an emptyDir: owned by uid 1001.
pod emptydir-nonroot-copy "$IMG" "  volumes: [{ name: p, emptyDir: {} }, { name: src, secret: { secretName: lexcipher-policy } }]
  initContainers:
    - name: copy
      image: $IMG
      imagePullPolicy: Never
      command: [\"sh\", \"-c\", \"cp /src/policy.bin /etc/lexcipher/policy.bin && chmod 0644 /etc/lexcipher/policy.bin\"]
      securityContext: { allowPrivilegeEscalation: false, capabilities: { drop: [ALL] } }
      volumeMounts: [{ name: p, mountPath: /etc/lexcipher }, { name: src, mountPath: /src, readOnly: true }]" \
  "      volumeMounts: [{ name: p, mountPath: /etc/lexcipher, readOnly: true }]"
# 6. A group/world-writable mode.
pod configmap-subpath-0666 "$IMG" "  volumes: [{ name: p, configMap: { name: lexcipher-policy, defaultMode: 0666 } }]" \
  "      volumeMounts: [{ name: p, mountPath: /etc/lexcipher/policy.bin, subPath: policy.bin, readOnly: true }]"

# 7. hostPath, root-owned 0644 on the node (last resort, see the docs).
pod hostpath-root "$IMG" "  volumes: [{ name: p, hostPath: { path: /srv/lexcipher/root/policy.bin, type: File } }]" \
  "      volumeMounts: [{ name: p, mountPath: /etc/lexcipher/policy.bin, readOnly: true }]"
# 8. hostPath, but the node file is owned by a non-root user.
pod hostpath-nonroot-owner "$IMG" "  volumes: [{ name: p, hostPath: { path: /srv/lexcipher/user/policy.bin, type: File } }]" \
  "      volumeMounts: [{ name: p, mountPath: /etc/lexcipher/policy.bin, readOnly: true }]"
# 9. OpenShift restricted-v2 style: arbitrary UID, group 0.
RUN_AS=1000680000 pod arbitrary-uid-gid0 "$IMG" "  volumes: [{ name: p, secret: { secretName: lexcipher-policy, defaultMode: 0444 } }]" \
  "      volumeMounts: [{ name: p, mountPath: /etc/lexcipher/policy.bin, subPath: policy.bin, readOnly: true }]" \
  "runAsGroup: 0, fsGroup: 1000680000,"
# 10. `image` volume: an OCI image that holds only the policy. Mounted as the directory:
#     containerd supports only directory subPaths for image volumes.
pod image-volume "$IMG" "  volumes: [{ name: p, image: { reference: $IMG_POLICY, pullPolicy: Never } }]" \
  "      volumeMounts: [{ name: p, mountPath: /etc/lexcipher, readOnly: true }]"

echo "== kind $(kubectl version -o json | python3 -c 'import sys,json;print(json.load(sys.stdin)["serverVersion"]["gitVersion"])'): policy.bin delivery"
expect baked                   Succeeded "POLICY-ENFORCED" "/etc/lexcipher/policy.bin: OK"
expect configmap-subpath       Succeeded "POLICY-ENFORCED" "/etc/lexcipher/policy.bin: OK"
expect secret-subpath-fsgroup  Succeeded "POLICY-ENFORCED" "/etc/lexcipher/policy.bin: OK"
expect configmap-directory     Failed    "inner_evp_generic_fetch:unsupported" "Too many levels of symbolic links"
expect emptydir-nonroot-copy   Failed    "inner_evp_generic_fetch:unsupported" "must be owned by root (uid 1001)"
expect configmap-subpath-0666  Failed    "inner_evp_generic_fetch:unsupported" "group/world writable (mode 666)"
expect hostpath-root           Succeeded "POLICY-ENFORCED" "/etc/lexcipher/policy.bin: OK"
expect hostpath-nonroot-owner  Failed    "inner_evp_generic_fetch:unsupported" "must be owned by root (uid 1001)"
expect arbitrary-uid-gid0      Succeeded "POLICY-ENFORCED" "/etc/lexcipher/policy.bin: OK"
expect image-volume            Succeeded "POLICY-ENFORCED" "/etc/lexcipher/policy.bin: OK"
exit $fail
