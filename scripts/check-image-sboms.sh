#!/usr/bin/env bash
# Fail unless every given image index (repo@sha256:…) carries a signed SPDX SBOM
# for both amd64 and arm64. Called by release.yml and beta.yml after signing.
#
#   CERT_ID=<signing workflow identity> CERT_ISSUER=<oidc issuer> \
#     scripts/check-image-sboms.sh ghcr.io/vigil-soc/vigil-backend@sha256:… …
#
# BuildKit puts one attestation manifest per platform in the index (os "unknown",
# annotation vnd.docker.reference.digest = the platform manifest it describes).
# Its layers hold the SBOM (predicate https://spdx.dev/Document) and provenance
# (https://slsa.dev/provenance/…), so the SPDX layer picks the right one.
# Local test: COSIGN_KEY=cosign.pub verifies against a key instead of CERT_*.
set -uo pipefail

if [ -n "${COSIGN_KEY:-}" ]; then
  verify=(--key "$COSIGN_KEY")
else
  : "${CERT_ID:?set CERT_ID}" "${CERT_ISSUER:?set CERT_ISSUER}"
  verify=(--certificate-identity "$CERT_ID" --certificate-oidc-issuer "$CERT_ISSUER")
fi
raw() { docker buildx imagetools inspect --raw "$1"; }

fail=0
for ref in "$@"; do
  repo=${ref%@*}
  index=$(raw "$ref") || { echo "::error::$repo: cannot read index $ref"; fail=1; continue; }
  for arch in amd64 arm64; do
    plat=$(jq -r --arg a "$arch" '.manifests[] | select(.platform.os == "linux" and .platform.architecture == $a) | .digest' <<<"$index")
    if [ -z "$plat" ]; then echo "::error::$repo: no linux/$arch manifest in the index"; fail=1; continue; fi
    sbom=""
    for att in $(jq -r --arg p "$plat" '.manifests[] | select(.platform.os == "unknown" and .annotations["vnd.docker.reference.digest"] == $p) | .digest' <<<"$index"); do
      if raw "$repo@$att" | jq -e '.layers[] | select(.annotations["in-toto.io/predicate-type"] == "https://spdx.dev/Document")' >/dev/null 2>&1; then
        sbom=$att; break
      fi
    done
    if [ -z "$sbom" ]; then echo "::error::$repo linux/$arch: no SPDX SBOM in the index for $plat"; fail=1; continue; fi
    if cosign verify "${verify[@]}" "$repo@$sbom" >/dev/null 2>&1; then
      echo "ok  $repo linux/$arch SBOM $sbom"
    else
      echo "::error::$repo linux/$arch: SBOM $sbom is not signed by the expected identity"; fail=1
    fi
  done
done
exit "$fail"
