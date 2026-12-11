#!/usr/bin/env python3
"""Assemble a local ARM64 QEMU runtime from an explicit development install.

This stages Mach-O dependencies for testing. Distribution still needs the
source and licence deliverables for QEMU, firmware and the dependency closure.
"""
import argparse
import shutil
import subprocess
from pathlib import Path

TOOLS = ("qemu-system-aarch64", "qemu-img")
FIRMWARE = ("edk2-aarch64-code.fd", "edk2-arm-vars.fd")
SYSTEM = ("/System/Library/", "/usr/lib/")


def read(*arguments):
    return subprocess.check_output(arguments, text=True)


def stage(runtime, output, entitlement):
    output.mkdir(mode=0o700)
    for name in ("bin", "lib", "share/qemu"):
        (output / name).mkdir(parents=True)
    for name in FIRMWARE:
        shutil.copyfile(runtime / "share/qemu" / name, output / "share/qemu" / name)
    relocated = {}

    def binary(source, target, *, dylib):
        actual = source.resolve(strict=True)
        if target in relocated:
            if relocated[target] != actual:
                raise RuntimeError(f"Conflicting runtime dependency for {target.name}")
            return
        relocated[target] = actual
        shutil.copy2(actual, target)
        target.chmod(0o755)
        changes = []
        dependencies = read("/usr/bin/otool", "-L", str(actual)).splitlines()[1:]
        if dylib:
            changes += ["-id", f"@rpath/{target.name}"]
            dependencies = dependencies[1:]
        for row in dependencies:
            reference = row.strip().split(" (compatibility", 1)[0]
            if reference.startswith(SYSTEM):
                continue
            path = Path(reference)
            if not path.is_absolute():
                raise RuntimeError(f"Resolve the non-system dependency first: {reference}")
            binary(path, output / "lib" / path.name, dylib=True)
            destination = "@loader_path/" + ("" if dylib else "../lib/") + path.name
            changes += ["-change", reference, destination]
        if changes:
            subprocess.run(["/usr/bin/install_name_tool", *changes, target], check=True)
        signature = ["/usr/bin/codesign", "--force", "--sign", "-"]
        if target.name == "qemu-system-aarch64":
            signature += ["--entitlements", entitlement]
        subprocess.run([*signature, target], check=True)
        subprocess.run(["/usr/bin/codesign", "--verify", "--strict", target], check=True)

    for name in TOOLS:
        binary(runtime / "bin" / name, output / "bin" / name, dylib=False)
    print(f"Staged {len(relocated) - len(TOOLS)} non-system libraries in {output}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("runtime", type=Path)
    parser.add_argument("output", type=Path)
    arguments = parser.parse_args()
    stage(arguments.runtime, arguments.output, Path(__file__).with_name("hvf.entitlements"))
