#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail

dest=${1:?usage: install-security-tools.sh NEW_ABSOLUTE_DIRECTORY}
[[ "$dest" = /* && "$(uname -s):$(uname -m)" = Linux:x86_64 ]]
umask 077
mkdir -- "$dest"

# SHA-256 digests of the official x86_64 Linux release assets. Verify the
# bytes before extracting only the named executable from each archive.
install_release() {
  local url=$1 sha=$2 asset=$3 member=$4 strip=$5
  local archive="$dest/$asset"
  curl --fail --show-error --silent --location --proto '=https' \
    --retry 2 --max-time 90 --output "$archive" "$url"
  printf '%s  %s\n' "$sha" "$archive" | sha256sum --strict --check -
  tar --extract --file "$archive" --directory "$dest" --strip-components="$strip" -- "$member"
}

install_release \
  'https://github.com/RustSec/rustsec/releases/download/cargo-audit%2Fv0.22.2/cargo-audit-x86_64-unknown-linux-gnu-v0.22.2.tgz' \
  ab28a1bdb54db4d5d8ad5981cf1f959410370b3d28250dbd35f6a44248620e39 \
  cargo-audit.tgz cargo-audit-x86_64-unknown-linux-gnu-v0.22.2/cargo-audit 1
install_release \
  'https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_x64.tar.gz' \
  551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb \
  gitleaks.tar.gz gitleaks 0
install_release \
  'https://github.com/CycloneDX/cyclonedx-rust-cargo/releases/download/cargo-cyclonedx-0.5.9/cargo-cyclonedx-x86_64-unknown-linux-gnu.tar.xz' \
  fb8dbee9f182173e062a64a387b21a0badc6fab8b2abf9294973f012972bf6d8 \
  cyclonedx.tar.xz cargo-cyclonedx-x86_64-unknown-linux-gnu/cargo-cyclonedx 1

test -x "$dest/cargo-audit"
test -x "$dest/gitleaks"
test -x "$dest/cargo-cyclonedx"
