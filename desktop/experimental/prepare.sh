#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
if [ "$#" -ne 3 ]; then
    echo 'usage: prepare.sh <new-lab-directory> <verified Ubuntu ARM64 qcow2> <wheel-directory>' >&2
    exit 2
fi
umask 077
mkdir "$1"
lab=$(CDPATH= cd -- "$1" && pwd)
image=$2
python3 "$root/appliance/seed.py" "$lab" "$3"
for vm in gateway client; do
    hdiutil makehybrid -iso -joliet -default-volume-name cidata -o "$lab/$vm-seed.iso" "$lab/$vm-seed" >/dev/null
done
qemu-img convert -f qcow2 -O raw -S 0 "$image" "$lab/gateway.raw"
qemu-img convert -f qcow2 -O raw "$image" "$lab/client.raw"
printf '%s\n' "$lab"
