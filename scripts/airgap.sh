#!/bin/sh
# scripts/airgap.sh — carry a release or beta into a site with no route out (epic #5139).
#
#   scripts/airgap.sh build <version> --arch amd64|arm64 [--identity <id>] [--out <dir>]
#       Connected side. Writes <out>/vigil-<version>-<arch>-<identity>/ from the
#       release's signed list (ghcr.io/vigil-soc/vigil-release:<version>).
#   scripts/airgap.sh check <bundle> --version <v> --trusted-root <file> [--identity <id>]
#       Site side, no network. Exits non-zero, naming what differed, on any mismatch.
#
# Identity: a release is signed by release.yml at tag v<version>, which is the
# default. A beta passes its own (SECURITY.md):
#   https://github.com/Vigil-SOC/vigil/.github/workflows/beta.yml@refs/heads/main
# `check` takes the identity from these, never from the bundle.
#
# The bundle:
#   images/          one OCI layout (skopeo's oci: transport). Each image in list.json
#                    by its <arch> platform manifest and layers, stored once per digest,
#                    under the list's name; vigil-release and the chart by the digest
#                    signed. Signatures are carried as cosign v3 writes them: the
#                    referrer index tagged <repo>:sha256-<hex>, whose manifests hold
#                    Sigstore bundles (application/vnd.dev.sigstore.bundle.v0.3+json),
#                    copied with skopeo beside the manifest they sign. Never `cosign save`.
#   list.json, vigil-<version>-source.tar.gz   from the vigil-release image
#   vigil-<version>.tgz                        the chart, as `helm pull` writes it
#   trusted_root.json  the Sigstore root the build used (cosign's TUF cache). For
#                      reference only: `check` uses it only when passed by path.
#   SHA256SUMS         every other file.
#
# What `check` trusts: the root passed and the identity. Each signature is checked
# with `cosign verify-blob-attestation` against the bytes of the manifest it signs;
# blobs are checked against their digests, so SHA256SUMS (unsigned) is a transfer
# check, and the signed manifests are what bind the content.
#
# Needs: skopeo, cosign (v3), helm, jq, coreutils, tar (build); cosign, jq, coreutils, tar,
# cmp and diff (check).
set -eu

REG=ghcr.io/vigil-soc
ISSUER=https://token.actions.githubusercontent.com
SIGN_TYPE=https://sigstore.dev/cosign/sign/v1
BUNDLE_TYPE=application/vnd.dev.sigstore.bundle.v0.3+json

die() { echo "error: $*" >&2; exit 1; }
usage() { sed -n '4,8p' "$0" >&2; exit 2; }
release_identity() { echo "https://github.com/Vigil-SOC/vigil/.github/workflows/release.yml@refs/tags/v$1"; }
sha() { sha256sum "$1" | cut -d' ' -f1; }
# The list's platform digest of image <i> for linux/<arch> (arm64 may be written arm64/v8).
platform_digest() {
  jq -r --argjson i "$1" --arg a "linux/$2" \
    '[.images[$i].platforms[] | select(.platform == $a or (.platform | startswith($a + "/")))][0].digest // empty' "$3"
}
# A list name as a pullable repository: no tag, Docker Hub's host written out.
repo_of() {
  r=${1%@*}; r=${r%:*}
  case ${r%%/*} in *.*|*:*|localhost) echo "$r" ;; *) echo "docker.io/$r" ;; esac
}

# ---------------------------------------------------------------------------
build() {
  [ $# -ge 1 ] || usage
  version=$1; shift
  arch='' identity='' out=.
  while [ $# -gt 0 ]; do
    case $1 in
      --arch) arch=${2:-}; shift 2 ;;
      --identity) identity=${2:-}; shift 2 ;;
      --out) out=${2:-}; shift 2 ;;
      *) usage ;;
    esac
  done
  case $arch in amd64|arm64) ;; *) die "--arch must be amd64 or arm64" ;; esac
  [ -n "$identity" ] || identity=$(release_identity "$version")
  for t in skopeo cosign helm jq sha256sum tar; do command -v "$t" >/dev/null || die "$t is not installed"; done

  # Name the bundle for its version, arch and signer: Vigil-SOC-vigil-beta.yml-refs-heads-main.
  slug=$(printf '%s' "${identity#https://github.com/}" | sed 's#\.github/workflows/##; s#[/@]#-#g; s#[^A-Za-z0-9._-]#_#g')
  dir=$out/vigil-$version-$arch-$slug
  [ ! -e "$dir" ] || die "$dir already exists"
  mkdir -p "$dir"
  dir=$(cd "$dir" && pwd)
  lay=$dir/images
  # A failed build leaves no partial bundle behind.
  tmp=$(mktemp -d); trap 'rc=$?; rm -rf "$tmp"; [ "$rc" = 0 ] || rm -rf "$dir"' EXIT

  # vigil-release and the chart: verified online against the identity, then copied
  # by that digest with their signatures.
  for a in "vigil-release $REG/vigil-release" "chart $REG/charts/vigil"; do
    what=${a%% *} repo=${a#* }
    # The raw manifest's hash: `inspect --format` refuses a Helm chart's config type.
    skopeo inspect --raw "docker://$repo:$version" >"$tmp/m" || die "$what: $repo:$version not found"
    d=sha256:$(sha "$tmp/m")
    echo "--- $what $repo@$d" >&2
    cosign verify --certificate-identity "$identity" --certificate-oidc-issuer "$ISSUER" "$repo@$d" >/dev/null 2>"$tmp/err" \
      || { cat "$tmp/err" >&2; die "$what: $repo@$d is not signed by $identity"; }
    copy "$what" "$repo" "$d" "$repo:$version" sig
    [ "$what" = chart ] || rel_digest=$d
  done

  # list.json and the source tree, out of the verified vigil-release layers.
  for l in $(jq -r '.layers[].digest' "$lay/blobs/sha256/${rel_digest#sha256:}"); do
    tar -xzf "$lay/blobs/sha256/${l#sha256:}" -C "$tmp" || die "vigil-release: layer $l is not a tar.gz"
  done
  [ -f "$tmp/list.json" ] && [ -f "$tmp/vigil-$version-source.tar.gz" ] || die "vigil-release: no list.json or vigil-$version-source.tar.gz"
  v=$(jq -r .version "$tmp/list.json")
  [ "$v" = "$version" ] || die "vigil-release: list.json is for $v, not $version"
  mv "$tmp/list.json" "$tmp/vigil-$version-source.tar.gz" "$dir/"
  list=$dir/list.json

  helm pull "oci://$REG/charts/vigil" --version "$version" -d "$dir" >/dev/null 2>"$tmp/helm.err" \
    || { cat "$tmp/helm.err" >&2; die "chart: helm pull failed"; }

  # Every image's chosen platform, by the list's digest. Third-party ones from
  # their publishers; Vigil's with their signatures. A digest shared by two names
  # (Compose's postgres:16-alpine, the chart's library/postgres:16-alpine) is stored
  # once and named twice: skopeo reuses the blobs already in the layout.
  n=$(jq '.images | length' "$list")
  i=0
  while [ "$i" -lt "$n" ]; do
    name=$(jq -r --argjson i "$i" '.images[$i].name' "$list")
    vigil=$(jq -r --argjson i "$i" '.images[$i].vigil' "$list")
    d=$(platform_digest "$i" "$arch" "$list")
    [ -n "$d" ] || die "$name: the list has no linux/$arch platform"
    echo "--- $name@$d" >&2
    sig=''
    [ "$vigil" = true ] && [ ! -f "$lay/blobs/sha256/${d#sha256:}" ] && sig=sig
    copy "$name" "$(repo_of "$name")" "$d" "$name" "$sig"
    i=$((i + 1))
  done

  root=${TUF_ROOT:-$HOME/.sigstore/root}/tuf-repo-cdn.sigstore.dev/targets/trusted_root.json
  [ -f "$root" ] || die "no trusted root at $root (cosign's TUF cache; set TUF_ROOT)"
  cp "$root" "$dir/trusted_root.json"
  (cd "$dir" && find . -type f ! -name SHA256SUMS | LC_ALL=C sort | xargs sha256sum > SHA256SUMS)

  # The bundle as written must pass the offline check.
  echo "--- checking $dir" >&2
  (check "$dir" --version "$version" --trusted-root "$dir/trusted_root.json" --identity "$identity")
  echo "wrote $dir"
}

# copy <what> <repo> <digest> <ref name> [sig]: one manifest into the layout, by digest,
# and with `sig` its cosign referrer index (tag sha256-<hex>) and every bundle it lists.
copy() {
  skopeo copy -q --preserve-digests "docker://$2@$3" "oci:$lay:$4" >/dev/null || die "$1: could not copy $2@$3"
  [ -n "${5:-}" ] || return 0
  t=$2:sha256-${3#sha256:}
  skopeo copy -q --all --preserve-digests "docker://$t" "oci:$lay:${4%:*}:sha256-${3#sha256:}" >/dev/null \
    || die "$1: no signature for $2@$3 ($t)"
}

# ---------------------------------------------------------------------------
check() {
  [ $# -ge 1 ] || usage
  b=$1; shift
  version='' root='' identity=''
  while [ $# -gt 0 ]; do
    case $1 in
      --version) version=${2:-}; shift 2 ;;
      --trusted-root) root=${2:-}; shift 2 ;;
      --identity) identity=${2:-}; shift 2 ;;
      *) usage ;;
    esac
  done
  [ -n "$version" ] || die "--version is required"
  [ -n "$root" ] || die "--trusted-root is required: the Sigstore root this site holds"
  [ -f "$root" ] || die "no trusted root at $root"
  [ -d "$b/images" ] || die "$b is not a bundle (no images/)"
  [ -n "$identity" ] || identity=$(release_identity "$version")
  for t in cosign jq sha256sum tar cmp diff; do command -v "$t" >/dev/null || die "$t is not installed"; done
  b=$(cd "$b" && pwd)
  root=$(cd "$(dirname "$root")" && pwd)/$(basename "$root")
  lay=$b/images
  ctmp=$(mktemp -d); trap 'rm -rf "$ctmp"' EXIT

  # The root: the one passed, always. The bundle's is reported, never picked up.
  root_sha=$(sha "$root")
  echo "trusted root: $root (sha256 $root_sha)"
  if [ "$root" = "$b/trusted_root.json" ]; then
    echo "  this is the bundle's own root, as named: compare its sha256 with the root Sigstore publishes"
  elif [ -f "$b/trusted_root.json" ] && [ "$(sha "$b/trusted_root.json")" != "$root_sha" ]; then
    echo "  the bundle carries a different root (sha256 $(sha "$b/trusted_root.json")): not used"
  fi

  # Every file against the manifest, nothing unlisted.
  [ -f "$b/SHA256SUMS" ] || die "no SHA256SUMS in $b"
  ! grep -Eq '(^[0-9a-f]{64}  /)|(\.\./)' "$b/SHA256SUMS" || die "SHA256SUMS names a path outside the bundle"
  (cd "$b" && sha256sum -c --strict --quiet SHA256SUMS) >"$ctmp/sums" 2>&1 \
    || { cat "$ctmp/sums" >&2; die "files differ from SHA256SUMS"; }
  (cd "$b" && find . -type f ! -name SHA256SUMS | LC_ALL=C sort) >"$ctmp/files"
  sed 's/^[0-9a-f]*  //' "$b/SHA256SUMS" | LC_ALL=C sort | diff - "$ctmp/files" >"$ctmp/extra" \
    || { cat "$ctmp/extra" >&2; die "files not in SHA256SUMS (>) or missing (<)"; }

  # Every blob against its digest: this, not SHA256SUMS, ties content to a signature.
  for f in "$lay"/blobs/sha256/*; do
    [ "$(sha "$f")" = "$(basename "$f")" ] || die "blob $(basename "$f") does not match its digest"
  done

  # vigil-release: its signature, then list.json and the source tree out of its layers.
  vd=$(ref_digest "$REG/vigil-release:$version") || die "vigil-release: no $REG/vigil-release:$version in the bundle"
  verify vigil-release "$vd"
  manifest_blobs vigil-release "$vd"
  mkdir "$ctmp/rel"
  for l in $(jq -r '.layers[].digest' "$lay/blobs/sha256/${vd#sha256:}"); do
    tar -xzf "$lay/blobs/sha256/${l#sha256:}" -C "$ctmp/rel" || die "vigil-release: layer $l is not a tar.gz"
  done
  list=$ctmp/rel/list.json
  [ -f "$list" ] || die "vigil-release: no list.json"
  v=$(jq -r .version "$list")
  [ "$v" = "$version" ] || die "vigil-release: the signed list is for $v, not $version"
  cmp -s "$list" "$b/list.json" || die "list.json differs from the signed list"
  src=vigil-$version-source.tar.gz
  [ -f "$ctmp/rel/$src" ] || die "vigil-release: no $src"
  cmp -s "$ctmp/rel/$src" "$b/$src" || die "$src differs from the one in the signed list image"

  # The chart: its signature, the tgz against its layer, and its version.
  cd_=$(ref_digest "$REG/charts/vigil:$version") || die "chart: no $REG/charts/vigil:$version in the bundle"
  verify chart "$cd_"
  manifest_blobs chart "$cd_"
  cl=$(jq -r '.layers[] | select(.mediaType == "application/vnd.cncf.helm.chart.content.v1.tar+gzip") | .digest' \
    "$lay/blobs/sha256/${cd_#sha256:}")
  [ -f "$b/vigil-$version.tgz" ] || die "chart: no vigil-$version.tgz"
  [ "sha256:$(sha "$b/vigil-$version.tgz")" = "$cl" ] || die "chart: vigil-$version.tgz is not the signed chart ($cl)"
  cv=$(tar -xzOf "$b/vigil-$version.tgz" vigil/Chart.yaml | sed -n 's/^version: *//p' | tr -d "\"'")
  [ "$cv" = "$version" ] || die "chart: the signed chart is version $cv, not $version"

  # Every image: the list's platform digest present, its blobs present, and Vigil's signed.
  n=$(jq '.images | length' "$list")
  arch=''
  for a in amd64 arm64; do
    d=$(platform_digest 0 "$a" "$list")
    [ -n "$d" ] && [ -f "$lay/blobs/sha256/${d#sha256:}" ] && { arch=$a; break; }
  done
  [ -n "$arch" ] || die "$(jq -r '.images[0].name' "$list"): no amd64 or arm64 platform manifest from the list in the bundle"
  : >"$ctmp/verified"
  i=0
  while [ "$i" -lt "$n" ]; do
    name=$(jq -r --argjson i "$i" '.images[$i].name' "$list")
    d=$(platform_digest "$i" "$arch" "$list")
    [ -n "$d" ] || die "$name: the list has no linux/$arch platform"
    [ -f "$lay/blobs/sha256/${d#sha256:}" ] || die "$name: linux/$arch manifest $d (from the list) is not in the bundle"
    # The layout's name must point at the list's digest, so a load by name gets what was checked.
    [ "$(ref_digest "$name" || :)" = "$d" ] || die "$name: images/index.json does not name it at the list's $d"
    manifest_blobs "$name" "$d"
    if [ "$(jq -r --argjson i "$i" '.images[$i].vigil' "$list")" = true ]; then
      verify "$name" "$d"
      echo "  $d  $name (signed)" >>"$ctmp/verified"
    else
      echo "  $d  $name" >>"$ctmp/verified"
    fi
    i=$((i + 1))
  done

  echo "PASS"
  echo "version:   $version"
  echo "identity:  $identity"
  echo "arch:      linux/$arch"
  echo "verified:"
  echo "  $vd  $REG/vigil-release:$version (signed)"
  echo "  $cd_  $REG/charts/vigil:$version (signed)"
  cat "$ctmp/verified"
  echo "SHA256SUMS: sha256 $(sha "$b/SHA256SUMS")"
}

# ref_digest <ref name>: the digest the layout's index names it by.
ref_digest() {
  d=$(jq -r --arg r "$1" '[.manifests[] | select(.annotations["org.opencontainers.image.ref.name"] == $r)][0].digest // empty' "$lay/index.json")
  [ -n "$d" ] && echo "$d"
}

# manifest_blobs <what> <digest>: every blob the manifest names is in the bundle.
manifest_blobs() {
  for x in $(jq -r '.config.digest, .layers[].digest' "$lay/blobs/sha256/${2#sha256:}"); do
    [ -f "$lay/blobs/sha256/${x#sha256:}" ] || die "$1: blob $x of manifest $2 is not in the bundle"
  done
}

# verify <what> <digest>: the manifest's bytes against a Sigstore bundle in its
# referrer index, by the passed root and identity. Any one bundle that verifies passes.
verify() {
  hex=${2#sha256:}
  : >"$ctmp/cosign"
  idx=$(jq -r --arg t ":sha256-$hex" '[.manifests[] | select(.annotations["org.opencontainers.image.ref.name"] // "" | endswith($t))][0].digest // empty' "$lay/index.json")
  [ -n "$idx" ] || die "$1: no signature for $2 in the bundle"
  for m in $(jq -r --arg t "$BUNDLE_TYPE" '.manifests[] | select(.artifactType == $t) | .digest' "$lay/blobs/sha256/${idx#sha256:}"); do
    s=$(jq -r --arg t "$BUNDLE_TYPE" '[.layers[] | select(.mediaType == $t)][0].digest // empty' "$lay/blobs/sha256/${m#sha256:}")
    [ -n "$s" ] || continue
    if cosign verify-blob-attestation --new-bundle-format --bundle "$lay/blobs/sha256/${s#sha256:}" \
        --trusted-root "$root" --certificate-identity "$identity" --certificate-oidc-issuer "$ISSUER" \
        --type "$SIGN_TYPE" "$lay/blobs/sha256/$hex" >"$ctmp/cosign" 2>&1; then
      return 0
    fi
  done
  grep -v deprecated "$ctmp/cosign" >&2 || :
  die "$1: $2 has no signature by $identity under the passed root"
}

cmd=${1:-}; [ $# -gt 0 ] && shift
case $cmd in
  build) build "$@" ;;
  check) check "$@" ;;
  *) usage ;;
esac
