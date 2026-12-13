#!/usr/bin/env bash
# Signs every release asset in DIR with the release key (OpenSSH signatures, namespace
# `aegis-os-release`) and writes signed SHA256SUMS and a versioned RELEASE_MANIFEST.
# Usage: scripts/release/sign.sh <private-key-file> <dir> [version]
set -euo pipefail

KEY="$1"
DIR="$2"
VERSION="${3:-${AEGIS_RELEASE_VERSION:-$(basename "$DIR")}}"
NAMESPACE="aegis-os-release"

KEY="$(cd "$(dirname "$KEY")" && pwd)/$(basename "$KEY")"

cd "$DIR"
rm -f SHA256SUMS RELEASE_MANIFEST ./*.sig
assets=()
while IFS= read -r f; do
  f="${f#./}"
  [[ -n "$f" && -f "$f" ]] && assets+=("$f")
done < <(LC_ALL=C find . -maxdepth 1 -type f ! -name '*.sig' ! -name 'SHA256SUMS' ! -name 'RELEASE_MANIFEST' | LC_ALL=C sort)

if [[ ${#assets[@]} -eq 0 ]]; then
  echo "no release assets in $DIR" >&2
  exit 1
fi

hash_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

if command -v sha256sum >/dev/null 2>&1; then
  sha256sum "${assets[@]}" > SHA256SUMS
else
  shasum -a 256 "${assets[@]}" > SHA256SUMS
fi

{
  printf 'format=aegis-release-manifest/v1\n'
  printf 'version=%s\n' "$VERSION"
  printf 'namespace=%s\n' "$NAMESPACE"
  printf 'sha256sums=%s\n' "$(hash_file SHA256SUMS)"
  for f in "${assets[@]}"; do
    sz="$(wc -c < "$f" | tr -d ' ')"
    printf 'asset=%s sha256=%s bytes=%s\n' "$f" "$(hash_file "$f")" "$sz"
  done
} > RELEASE_MANIFEST

for f in "${assets[@]}" SHA256SUMS RELEASE_MANIFEST; do
  ssh-keygen -Y sign -q -f "$KEY" -n "$NAMESPACE" "$f"
done
echo "signed ${#assets[@]} assets + SHA256SUMS + RELEASE_MANIFEST (version=$VERSION)"
