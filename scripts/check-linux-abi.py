#!/usr/bin/env python3
"""Reject release binaries requiring glibc newer than the supported baseline."""

import argparse
from pathlib import Path
import re
import subprocess


def required_glibc(version_info):
    names = set(re.findall(r"\bName:\s+(GLIBC_[A-Za-z0-9_.]+)", version_info))
    if not names:
        raise ValueError("No glibc version requirements found")
    versions = []
    for name in names:
        if not re.fullmatch(r"GLIBC_\d+(?:\.\d+)+", name):
            raise ValueError("Unrecognized glibc requirement: " + name)
        versions.append(tuple(map(int, name.removeprefix("GLIBC_").split("."))))
    return max(versions)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--max-glibc", default="2.35")
    parser.add_argument("binaries", nargs="+", type=Path)
    args = parser.parse_args()
    limit = tuple(map(int, args.max_glibc.split(".")))
    for binary in args.binaries:
        info = subprocess.check_output(
            ["readelf", "--version-info", "--wide", str(binary)], text=True
        )
        required = required_glibc(info)
        version = ".".join(map(str, required))
        print(f"{binary.name}: requires glibc >= {version}")
        if required > limit:
            parser.exit(
                1,
                f"{binary}: glibc {version} exceeds release baseline {args.max_glibc}\n",
            )


if __name__ == "__main__":
    main()
