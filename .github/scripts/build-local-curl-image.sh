#!/bin/bash
# Builds a minimal curl image from the runner's own binaries, so the bypass
# suite can start containers without pulling from any registry.
set -euo pipefail

TAG="${1:-buildfence-curl:local}"
ROOT="$(mktemp -d)"
trap 'rm -rf "${ROOT}"' EXIT

CURL="$(command -v curl)"
for f in "${CURL}" $(ldd "${CURL}" | grep -oE '/[^ ]+'); do
    cp -L --parents "${f}" "${ROOT}/"
done
mkdir -p "${ROOT}/etc/ssl/certs" "${ROOT}/tmp"
# Relay mode shows the container the real certificate, so it needs real roots.
cp -L /etc/ssl/certs/ca-certificates.crt "${ROOT}/etc/ssl/certs/"
printf 'hosts: files dns\n' > "${ROOT}/etc/nsswitch.conf"

tar -C "${ROOT}" -c . | docker import -c "ENTRYPOINT [\"${CURL}\"]" - "${TAG}" > /dev/null
docker run --rm --network none "${TAG}" --version | head -1
