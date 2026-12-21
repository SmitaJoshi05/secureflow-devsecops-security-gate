#!/usr/bin/env bash
# Fetch a fixed Syft release and verify its pinned release SHA-256.
set -euo pipefail
[[ "$(uname -s)" == Linux && "$(uname -m)" == x86_64 ]] || exit 1
version=1.42.0
dest="${1:?provide tools bin directory}"
mkdir -p "$dest"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
asset="syft_${version}_linux_amd64.tar.gz"
base="https://github.com/anchore/syft/releases/download/v$version"
curl --fail --silent --show-error --location --retry 3 --proto '=https' "$base/$asset" -o "$tmp/$asset"
(cd "$tmp"; printf '%s  %s\n' 23bec7de5db0ba05590c676a338a8cd49e635df63e6c404c34d437e2c57f1a77 "$asset" | sha256sum -c -)
tar -xzf "$tmp/$asset" -C "$tmp" -- syft
install -m 0755 "$tmp/syft" "$dest/syft"
