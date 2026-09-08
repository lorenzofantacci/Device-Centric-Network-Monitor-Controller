#!/bin/sh
# Run as an ordinary build user. Install into a user-writable staging prefix.
# Prerequisites: build-essential autoconf automake libtool pkg-config
#               libpcap-dev git
set -eu
if [ "$#" -ne 2 ]; then
  echo "usage: tools/build_ndpi.sh BUILD_DIRECTORY INSTALL_PREFIX" >&2
  exit 2
fi
repo_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
build_dir=$1
install_prefix=$2
revision=375f99ef9fb4999d778b57bbeece171b3fa9fba6
if [ ! -d "$build_dir" ]; then
  git clone --depth 1 --branch 5.0 https://github.com/ntop/nDPI.git "$build_dir"
fi
[ "$(git -C "$build_dir" rev-parse HEAD)" = "$revision" ] || exit 1
git -C "$build_dir" diff --quiet HEAD --
cd "$build_dir"
./autogen.sh
./configure --prefix="$install_prefix"
make -j2
make install

mkdir -p "$install_prefix/share/licenses/ndpi"
cp COPYING "$install_prefix/share/licenses/ndpi/NDPI-LGPL-3.0.txt"
cp "$repo_dir/third_party/GPL-3.0.txt" "$install_prefix/share/licenses/ndpi/"
cp "$repo_dir/THIRD_PARTY_NOTICES.md" "$install_prefix/share/licenses/ndpi/"
