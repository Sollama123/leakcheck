#!/bin/sh
# Usage: scripts/build-release.sh v1.2.3 [outdir]
# Builds the release archives and SHA256SUMS. Needs go, tar and zip.
set -eu
tag=${1:?usage: build-release.sh TAG [outdir]}
out=${2:-dist}
root=$(cd "$(dirname "$0")/.." && pwd)
mkdir -p "$out"
out=$(cd "$out" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
for target in darwin/amd64 darwin/arm64 linux/amd64 linux/arm64 windows/amd64 windows/arm64; do
  os=${target%/*}
  arch=${target#*/}
  name=leakcheck_${tag#v}_${os}_${arch}
  bin=leakcheck
  [ "$os" = windows ] && bin=leakcheck.exe
  mkdir -p "$work/$name"
  (cd "$root" && CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -trimpath \
    -ldflags "-s -w -X github.com/Sollama123/leakcheck/internal/scan.Version=${tag#v}" \
    -o "$work/$name/$bin" .)
  cp "$root/LICENSE" "$root/README.md" "$work/$name/"
  if [ "$os" = windows ]; then
    (cd "$work" && zip -qr "$out/$name.zip" "$name")
  else
    tar -C "$work" -czf "$out/$name.tar.gz" "$name"
  fi
done
cd "$out"
if command -v sha256sum >/dev/null 2>&1; then
  sha256sum leakcheck_* > SHA256SUMS
else
  shasum -a 256 leakcheck_* > SHA256SUMS
fi
