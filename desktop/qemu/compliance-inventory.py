#!/usr/bin/env python3
"""Inventory the installed formulae and licence files in a staged runtime."""
import argparse
import hashlib
import json
import re
import shutil
import subprocess
from pathlib import Path


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def inventory(original, staged, output):
    closure = {}
    visited = set()

    def record(binary, asset):
        canonical = binary.resolve(strict=True)
        if asset in visited:
            return
        visited.add(asset)
        parts = canonical.parts
        cellar = parts.index("Cellar")
        name, version = parts[cellar + 1:cellar + 3]
        package = Path(*parts[:cellar + 3])
        formula = package / ".brew" / (name + ".rb")
        specification = formula.read_text()
        sources = re.findall(r'^  url "([^"]+)"', specification, re.MULTILINE)
        checksums = re.findall(r'^  sha256 "([a-f0-9]+)"', specification, re.MULTILINE)
        details = closure.setdefault(name, {
            "version": version, "upstream_urls": sources, "upstream_sha256": checksums,
            "assets": [],
        })
        if details["version"] != version:
            raise ValueError(f"Multiple installed versions of {name}")
        details["assets"].append({
            "file": asset, "source_install_sha256": digest(canonical), "staged_sha256": digest(staged / asset)
        })
        package_output = output / "components" / name
        package_output.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(formula, package_output / formula.name)
        for notice in package.iterdir():
            if notice.is_file() and re.match(r"^(license|licence|copying|copyright|notice)(\.|$)", notice.name, re.I):
                shutil.copyfile(notice, package_output / notice.name)
        rows = subprocess.check_output(["/usr/bin/otool", "-L", canonical], text=True).splitlines()[1:]
        if asset.startswith("lib/"):
            rows = rows[1:]
        for row in rows:
            path = row.strip().split(" (compatibility", 1)[0]
            if not path.startswith(("/System/Library/", "/usr/lib/")):
                dependency = Path(path)
                record(dependency, "lib/" + dependency.name)

    for binary in ("qemu-system-aarch64", "qemu-img"):
        record(original / "bin" / binary, "bin/" + binary)
    firmware = {}
    for filename in ("edk2-aarch64-code.fd", "edk2-arm-vars.fd"):
        asset = staged / "share/qemu" / filename
        firmware[filename] = digest(asset)
    shutil.copyfile(original / "share/qemu/edk2-licenses.txt", output / "edk2-licenses.txt")
    result = {"host_components": closure, "firmware_sha256": firmware}
    (output / "components.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    return len(closure)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("original", type=Path)
    parser.add_argument("staged", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    print(f"Recorded {inventory(args.original, args.staged, args.output)} formulae.")
