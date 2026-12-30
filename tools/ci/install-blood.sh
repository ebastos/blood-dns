#!/bin/sh
# Install the pinned Blood toolchain (the version blood-dns is tested
# with) into $BLOOD_INSTALL_DIR (default ~/.local/blood), verifying its
# SHA-256. Intended for CI and fresh development machines; mirrors the
# manual install in Blood's documentation.
set -eu

version=0.0.27

case "$(uname -sm)" in
    "Darwin arm64")
        host=macos-arm64
        sha256=cc95dee3f8a31e936fe7514a99278d6b0498cbb72079a117b37cb08515e1ce2a
        ;;
    "Linux x86_64")
        host=linux-x86_64
        sha256=cf8ed8424b7a6bf28425c3464ba9f4d4c005bd0a3c424a14df612ece0e28878a
        ;;
    "Linux aarch64")
        host=linux-arm64
        sha256=ad4bcbe4fe12e65ca046b0d20f3ee0da6071c7149c9a466cf1626da9133971a8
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
