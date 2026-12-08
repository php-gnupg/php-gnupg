#!/bin/sh
# Build GnuPG, its libraries and GPGME from source into a single prefix.
#
# Usage: build-gnupg.sh <prefix>
#
# Versions can be overridden using the environment variables below.

set -eu

PREFIX="${1:?usage: build-gnupg.sh <prefix>}"

LIBGPG_ERROR_VERSION="${LIBGPG_ERROR_VERSION:-1.62}"
LIBGCRYPT_VERSION="${LIBGCRYPT_VERSION:-1.12.5}"
LIBASSUAN_VERSION="${LIBASSUAN_VERSION:-3.0.2}"
LIBKSBA_VERSION="${LIBKSBA_VERSION:-1.9.2}"
NPTH_VERSION="${NPTH_VERSION:-1.8}"
GNUPG_VERSION="${GNUPG_VERSION:-2.5.24}"
GPGME_VERSION="${GPGME_VERSION:-2.3.1}"

BASE_URL="https://gnupg.org/ftp/gcrypt"
BUILD_DIR="${BUILD_DIR:-$(mktemp -d)}"
JOBS="$(nproc 2>/dev/null || echo 2)"

export PATH="$PREFIX/bin:$PATH"
export PKG_CONFIG_PATH="$PREFIX/lib/pkgconfig${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
export CPPFLAGS="-I$PREFIX/include"
export LDFLAGS="-L$PREFIX/lib -Wl,-rpath,$PREFIX/lib"

build() {
    name="$1"
    version="$2"
    shift 2
    echo "==> Building $name $version"
    cd "$BUILD_DIR"
    curl -fsSL --retry 3 -o "$name-$version.tar.bz2" "$BASE_URL/$name/$name-$version.tar.bz2"
    tar -xjf "$name-$version.tar.bz2"
    cd "$name-$version"
    ./configure --prefix="$PREFIX" --disable-doc "$@" > configure.out 2>&1 || { tail -n 50 configure.out; exit 1; }
    make -j"$JOBS" > make.out 2>&1 || { tail -n 100 make.out; exit 1; }
    make install > install.out 2>&1 || { tail -n 50 install.out; exit 1; }
}

mkdir -p "$PREFIX"

build libgpg-error "$LIBGPG_ERROR_VERSION" --disable-nls --disable-tests
build libgcrypt "$LIBGCRYPT_VERSION"
build libassuan "$LIBASSUAN_VERSION"
build libksba "$LIBKSBA_VERSION"
build npth "$NPTH_VERSION"
build gnupg "$GNUPG_VERSION" --disable-nls --disable-ldap --disable-gnutls --disable-ntbtls \
    --disable-dirmngr --disable-scdaemon --disable-g13 --disable-tpm2d --disable-wks-tools \
    --disable-photo-viewers --disable-card-support
build gpgme "$GPGME_VERSION" --disable-gpg-test --disable-gpgsm-test --disable-gpgconf-test \
    --disable-g13-test

"$PREFIX/bin/gpg" --version | head -n 2
