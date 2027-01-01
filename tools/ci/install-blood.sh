#!/bin/sh
# Install the pinned Blood toolchain (the version blood-dns is tested
# with) into $BLOOD_INSTALL_DIR (default ~/.local/blood), verifying its
# SHA-256. Intended for CI and fresh development machines; mirrors the
# manual install in Blood's documentation.
set -eu

version=0.0.30

case "$(uname -sm)" in
    "Darwin arm64")
        host=macos-arm64
        sha256=302e8fa1c7cdf15822870f8c4577eb7fd1f4796f06beedba6f545f2ac55007ed
        ;;
    "Linux x86_64")
        host=linux-x86_64
        sha256=634709a5df3dcea0b6922ad6d48c426cfe92987f1457c4a13e678ab4915cf1ab
        ;;
    "Linux aarch64")
        host=linux-arm64
        sha256=db755c912a1de54152ba1cb7bebcc0cf7266356416df4f29e650df3bae96a387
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
