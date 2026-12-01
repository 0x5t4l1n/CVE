#!/bin/sh
# Pinned Linux x86_64 release used by ubuntu-latest. Digest verified against
# https://api.github.com/repos/Allra-Fintech/texio/releases/tags/v0.1.3
# Local users on other platforms can set TEXIO_BINARY to Texio 0.1.3.
set -eu
install_dir=${1:?Usage: install_texio.sh ABSOLUTE_INSTALL_DIRECTORY}
archive_dir=$(mktemp -d)
trap 'rm -rf "$archive_dir"' EXIT HUP INT TERM
curl --proto '=https' --proto-redir '=https' \
  --fail --location --silent --show-error --retry 3 \
  https://github.com/Allra-Fintech/texio/releases/download/v0.1.3/texio-x86_64-unknown-linux-gnu.tar.gz \
  --output "$archive_dir/texio.tar.gz"
printf '%s  %s\n' \
  015a8e6901af38775fcdb75e4e32607019765e4b948176e861c3ba01b772b10e \
  "$archive_dir/texio.tar.gz" | sha256sum --check --strict
# Only install the executable; no release-supplied scripts are run.
tar -xzf "$archive_dir/texio.tar.gz" -C "$archive_dir" ./texio
mkdir -p "$install_dir"
install -m 755 "$archive_dir/texio" "$install_dir/texio"
test "$("$install_dir/texio" --version)" = 'texio 0.1.3'
