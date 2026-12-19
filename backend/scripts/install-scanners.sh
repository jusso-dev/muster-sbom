#!/bin/sh
# Installs pinned syft / trivy / osv-scanner releases and verifies each download against the
# checksum file published with that release. Any failure fails the image build (no `|| true`).
# Bump versions deliberately; never pipe a script from a moving branch into sh.
set -eu

SYFT_VERSION="${SYFT_VERSION:-1.58.0}"
TRIVY_VERSION="${TRIVY_VERSION:-0.77.0}"
OSV_VERSION="${OSV_VERSION:-2.8.0}"
DEST="${DEST:-/usr/local/bin}"

arch="$(uname -m)"
case "$arch" in
  x86_64|amd64) goarch=amd64; trivyarch=64bit ;;
  aarch64|arm64) goarch=arm64; trivyarch=ARM64 ;;
  *) echo "unsupported arch: $arch" >&2; exit 1 ;;
esac

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
cd "$work"

fetch() { curl -fsSL --proto '=https' --tlsv1.2 -o "$2" "$1"; }

verify() { # file checksums
  expected="$(grep " $1\$" "$2" | awk '{print $1}')"
  [ -n "$expected" ] || { echo "no checksum for $1" >&2; exit 1; }
  echo "$expected  $1" | sha256sum -c -
}

# syft
f="syft_${SYFT_VERSION}_linux_${goarch}.tar.gz"
fetch "https://github.com/anchore/syft/releases/download/v${SYFT_VERSION}/$f" "$f"
fetch "https://github.com/anchore/syft/releases/download/v${SYFT_VERSION}/syft_${SYFT_VERSION}_checksums.txt" syft.sums
verify "$f" syft.sums
tar -xzf "$f" syft && install -m 0755 syft "$DEST/syft"

# trivy
f="trivy_${TRIVY_VERSION}_Linux-${trivyarch}.tar.gz"
fetch "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/$f" "$f"
fetch "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_checksums.txt" trivy.sums
verify "$f" trivy.sums
tar -xzf "$f" trivy && install -m 0755 trivy "$DEST/trivy"

# osv-scanner
f="osv-scanner_linux_${goarch}"
fetch "https://github.com/google/osv-scanner/releases/download/v${OSV_VERSION}/$f" "$f"
fetch "https://github.com/google/osv-scanner/releases/download/v${OSV_VERSION}/osv-scanner_SHA256SUMS" osv.sums
verify "$f" osv.sums
install -m 0755 "$f" "$DEST/osv-scanner"

"$DEST/syft" version >/dev/null && "$DEST/trivy" --version >/dev/null && "$DEST/osv-scanner" --version >/dev/null
echo "scanners installed: syft $SYFT_VERSION, trivy $TRIVY_VERSION, osv-scanner $OSV_VERSION"
