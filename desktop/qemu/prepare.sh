#!/bin/sh
set -eu
desktop=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
if [ "$#" -ne 4 ]; then
    echo "usage: prepare.sh NEW_APPLIANCE VERIFIED_UBUNTU_QCOW2 WHEEL_DIRECTORY QEMU_RUNTIME" >&2
    exit 2
fi
umask 077
mkdir "$1"
appliance=$(CDPATH= cd -- "$1" && pwd)
image=$2
runtime=$4
python3 "$desktop/experimental/appliance/seed.py" "$appliance" "$3" --provider qemu
hdiutil makehybrid -iso -joliet -default-volume-name cidata -o "$appliance/seed.iso" "$appliance/gateway-seed" >/dev/null
"$runtime/bin/qemu-img" convert -f qcow2 -O qcow2 "$image" "$appliance/gateway.qcow2"
"$runtime/bin/qemu-img" resize "$appliance/gateway.qcow2" 6G
cp "$runtime/share/qemu/edk2-arm-vars.fd" "$appliance/vars.fd"
python3 - "$appliance/appliance.json" <<'PY'
import json
import sys
import uuid
from pathlib import Path
Path(sys.argv[1]).write_text(json.dumps({"version": 1, "id": str(uuid.uuid4())}))
PY
printf '%s\n' "$appliance"
