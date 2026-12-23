#!/usr/bin/env python3
"""Generate the signed-update manifest from release artifacts.

Usage: python3 scripts/gen-update-manifest.py <version> <tag> <dist_dir>
Writes <dist_dir>/aisafeguard-update.json (UTF-8, LF, compact JSON).
CI/caller signs it with `aisafeguard sign-manifest`; clients verify the
signature and require manifest.version == tag without leading 'v'.
"""
import hashlib
import json
import pathlib
import sys


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def main() -> int:
    if len(sys.argv) != 4:
        print(__doc__, file=sys.stderr)
        return 2
    version = sys.argv[1].strip()
    tag = sys.argv[2].strip()
    dist = pathlib.Path(sys.argv[3])
    if version.startswith("v"):
        print("version must not start with v", file=sys.stderr)
        return 2
    if tag != f"v{version}":
        print(f"tag/version mismatch: {tag} != v{version}", file=sys.stderr)
        return 2

    manifest = {"schema": 1, "version": version, "tag": tag}
    targets = {
        "linux": ("aisafeguard", "linux"),
        "windows": ("aisafeguard-windows-x64.zip", "windows"),
    }
    for platform_name, (filename, key) in targets.items():
        path = dist / filename
        if not path.is_file():
            print(f"missing release artifact: {path}", file=sys.stderr)
            return 1
        manifest[key] = {
            "file": filename,
            "sha256": sha256_file(path),
            "size": path.stat().st_size,
        }

    out = dist / "aisafeguard-update.json"
    out.write_text(
        json.dumps(manifest, ensure_ascii=False, separators=(",", ":")) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    print(f"wrote {out} ({out.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
