#!/bin/sh
# Install the pinned Blood toolchain (the version blood-dns is tested
# with) into $BLOOD_INSTALL_DIR (default ~/.local/blood), verifying its
# SHA-256. Intended for CI and fresh development machines; mirrors the
# manual install in Blood's documentation.
set -eu

version=0.0.28

case "$(uname -sm)" in
    "Darwin arm64")
        host=macos-arm64
        sha256=67037f4b13d6e8eacfd9f320dac2a02f9f6fe393263bed06d02ba281db2d9ee1
        ;;
    "Linux x86_64")
        host=linux-x86_64
        sha256=6722f48ec0407017595c0539682077132385607710f1657e3766884a6483365b
        ;;
    "Linux aarch64")
        host=linux-arm64
        sha256=657610f36a2c0b04148a651f2f1308f58ef304e11f2991a4b7e0ad2207db1bce
        ;;
    *)
        echo "install-blood: no prebuilt blood $version for $(uname -sm)" >&2
        exit 1
        ;;
esac

dir=${BLOOD_INSTALL_DIR:-$HOME/.local/blood}

if [ ! -e "$dir" ] && [ ! -L "$dir" ]; then
    mkdir -p "$HOME/.local"
    tmp=$(mktemp -d "$HOME/.local/blood.XXXXXX")
    trap 'rm -rf "$tmp"' EXIT
    archive="blood-$version-$host.tar.gz"
    url="https://github.com/anomalyco/blood/releases/download/v$version/$archive"

    curl -fsSL "$url" -o "$tmp/$archive"
    if command -v sha256sum >/dev/null; then
        echo "$sha256  $tmp/$archive" | sha256sum -c -
    else
        echo "$sha256  $tmp/$archive" | shasum -a 256 -c -
    fi

    mkdir -m 0755 "$tmp/install"
    tar -xzf "$tmp/$archive" -C "$tmp/install"
    if [ ! -x "$tmp/install/blood" ] || [ ! -s "$tmp/install/std-store/sysroot.k2" ]; then
        echo "install-blood: archive did not contain blood and std-store" >&2
        exit 1
    fi
    mv "$tmp/install" "$dir"
fi

"$dir/blood" --version | grep -q "^blood $version " || {
    echo "install-blood: $dir does not hold blood $version" >&2
    "$dir/blood" --version >&2 || true
    exit 1
}

if [ -n "${GITHUB_PATH:-}" ]; then
    echo "$dir" >> "$GITHUB_PATH"
else
    echo "blood installed: add $dir to PATH (export PATH=\"$dir:\$PATH\")"
fi
