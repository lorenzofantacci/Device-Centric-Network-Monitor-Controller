#!/usr/bin/env python3
"""Build the external shim against an installed, pinned shared libnDPI 5.0."""

from __future__ import annotations

import argparse
import subprocess
from pathlib import Path


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prefix", type=Path, required=True)
    parser.add_argument("--cc", default="cc")
    args = parser.parse_args()
    prefix = args.prefix.resolve()
    if not (prefix / "lib" / "libndpi.so").is_file():
        parser.error(
            "prefix must contain shared lib/libndpi.so; static linking is not supported"
        )
    output = prefix / "lib" / "libdcnmc_ndpi.so"
    output.parent.mkdir(parents=True, exist_ok=True)
    source = Path(__file__).resolve().parents[1] / "native" / "ndpi_shim.c"
    subprocess.run(
        [
            args.cc,
            "-shared",
            "-fPIC",
            "-O2",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-I" + str(prefix / "include" / "ndpi"),
            str(source),
            "-L" + str(prefix / "lib"),
            "-Wl,-rpath,$ORIGIN",
            str(prefix / "lib" / "libndpi.so"),
            "-o",
            str(output),
        ],
        check=True,
    )
    print(output)


if __name__ == "__main__":
    main()
