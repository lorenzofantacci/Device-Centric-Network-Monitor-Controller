#!/bin/sh
# Run in a newly provisioned QEMU appliance. Keep Ubuntu's tc available for rollback.
set -eu
export DEBIAN_FRONTEND=noninteractive
apt-get -o DPkg::Lock::Timeout=90 -qy --no-install-recommends install bison flex
build=$(mktemp -d)
trap 'find "$build" -depth -delete' EXIT
cd "$build"
version=6.18.0
archive="iproute2-$version.tar.xz"
curl --fail --silent --show-error --location --max-time 90 \
    "https://www.kernel.org/pub/linux/utils/net/iproute2/$archive" -o "$archive"
echo "6ba520e1975e4c50dc931eeae91ea37c198b8a173744885f8895b84325f9d456  $archive" | sha256sum -c -
tar -xf "$archive"
cd "iproute2-$version"
./configure
make -j2
dpkg-divert --local --rename --add /usr/sbin/tc
install -m 0755 tc/tc /usr/sbin/tc
apt-get clean
tc -V
