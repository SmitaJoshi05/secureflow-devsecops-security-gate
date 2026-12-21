#!/usr/bin/env bash
# Install the exact scanner versions for Linux x86_64, into a dedicated tools directory.
set -euo pipefail
[[ "$(uname -s)" == Linux && "$(uname -m)" == x86_64 ]] || {
  echo "This installer supports Linux x86_64 only." >&2; exit 1;
}
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
dest="${1:-$root/.scanner-tools}"
mkdir -p "$dest/bin"
dest="$(cd "$dest" && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
download() {
  local url="$1" sha="$2" file="$3" binary="$4"
  curl --fail --silent --show-error --location --retry 3 --proto '=https' "$url" -o "$tmp/$file"
  (cd "$tmp" && printf '%s  %s\n' "$sha" "$file" | sha256sum -c -)
  tar -xzf "$tmp/$file" -C "$tmp" -- "$binary"
  install -m 0755 "$tmp/$binary" "$dest/bin/$binary"
}
download 'https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_x64.tar.gz' \
  '551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb' \
  'gitleaks_8.30.1_linux_x64.tar.gz' gitleaks
download 'https://github.com/aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_Linux-64bit.tar.gz' \
  'c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6' \
  'trivy_0.77.0_Linux-64bit.tar.gz' trivy
python3 -m venv "$dest/semgrep-env"
"$dest/semgrep-env/bin/python" -m pip install -r "$root/cli/requirements-semgrep.txt"
printf 'Scanner binaries installed. Add these directories to PATH:\n%s\n%s\n' "$dest/bin" "$dest/semgrep-env/bin"
