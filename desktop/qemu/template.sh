#!/bin/sh
set -eu
desktop=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
if [ "$#" -ne 6 ]; then
    echo "usage: template.sh NEW_TEMPLATE UBUNTU_QCOW2 SHA256 WHEEL_DIRECTORY QEMU_RUNTIME RELEASE" >&2
    exit 2
fi
umask 077
actual=$(shasum -a 256 "$2" | cut -d ' ' -f 1)
test "$actual" = "$3" || { echo "Ubuntu image checksum mismatch" >&2; exit 1; }
work=$(mktemp -d)
trap 'find "$work" -depth -delete' EXIT
python3 "$desktop/experimental/appliance/seed.py" "$work" "$4" --provider qemu
mkdir "$1"
template=$(CDPATH= cd -- "$1" && pwd)
hdiutil makehybrid -iso -joliet -default-volume-name cidata -o "$template/seed.iso" "$work/gateway-seed" >/dev/null
cp "$2" "$template/gateway.qcow2"
cp "$5/share/qemu/edk2-arm-vars.fd" "$template/vars.fd"
python3 - "$template" "$6" <<'PY'
import hashlib
import json
import sys
from pathlib import Path
root = Path(sys.argv[1])
artifacts = {}
for name in ("gateway.qcow2", "seed.iso", "vars.fd"):
    file = root / name
    with file.open("rb") as stream:
        checksum = hashlib.file_digest(stream, "sha256").hexdigest()
    artifacts[name] = {"size": file.stat().st_size, "sha256": checksum}
(root / "template.json").write_text(json.dumps({"schema": 1, "release": sys.argv[2], "files": artifacts}))
PY
