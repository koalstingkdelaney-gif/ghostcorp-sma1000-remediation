#!/usr/bin/env python3
"""
evidence_pack.py — package evidence files with a SHA-256 manifest, and
verify a package later against that manifest.

Built for the COPY stage of the Universal Zero-Day / KEV Remediation
system: configuration and log exports are captured off-box BEFORE any
patching, and their integrity must be provable afterward — during the
VERIFY diff, during incident response, and during any later review.
A manifest that cannot be re-verified is not evidence.

Usage:
    evidence_pack.py pack MANIFEST.json PATH [PATH ...] [--label TEXT]
    evidence_pack.py verify MANIFEST.json [--root DIR]

    pack    Walk each PATH (file or directory, recursively), hash every
            file with SHA-256, and write MANIFEST.json containing each
            file's path, size, SHA-256, and mtime, plus a bundle hash
            over the sorted per-file hashes. Paths in the manifest are
            relative to the current directory (or absolute, with --absolute).
    verify  Re-hash every file listed in MANIFEST.json and report
            OK / MODIFIED / MISSING per file. Exit 0 only if every file
            matches and the bundle hash recomputes.

Exit codes: 0 = success / all verified, 1 = verification failed,
            2 = usage / I/O error.

Defensive use only. This tool never modifies the files it packages.
"""

import argparse
import hashlib
import json
import os
import sys
from datetime import datetime, timezone

CHUNK = 1024 * 1024


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            block = fh.read(CHUNK)
            if not block:
                break
            h.update(block)
    return h.hexdigest()


def iter_files(paths):
    for p in paths:
        if os.path.isfile(p):
            yield p
        elif os.path.isdir(p):
            for root, dirs, names in os.walk(p):
                dirs.sort()
                for name in sorted(names):
                    yield os.path.join(root, name)
        else:
            raise FileNotFoundError(p)


def bundle_hash(entries):
    h = hashlib.sha256()
    for e in sorted(entries, key=lambda x: x["path"]):
        h.update(f"{e['sha256']}  {e['path']}\n".encode("utf-8"))
    return h.hexdigest()


def cmd_pack(args):
    try:
        files = sorted(set(iter_files(args.paths)))
    except FileNotFoundError as exc:
        print(f"error: no such file or directory: {exc}", file=sys.stderr)
        return 2
    if not files:
        print("error: no files found to package", file=sys.stderr)
        return 2

    entries = []
    for path in files:
        try:
            digest = sha256_file(path)
            st = os.stat(path)
        except OSError as exc:
            print(f"error: cannot read {path}: {exc}", file=sys.stderr)
            return 2
        shown = path if args.absolute else os.path.relpath(path)
        entries.append({
            "path": shown,
            "sha256": digest,
            "size_bytes": st.st_size,
            "mtime_utc": datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).isoformat(),
        })

    manifest = {
        "format": "ghostcorp-evidence-pack/1",
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "label": args.label or "",
        "file_count": len(entries),
        "bundle_sha256": bundle_hash(entries),
        "entries": entries,
    }
    try:
        with open(args.manifest, "w", encoding="utf-8") as fh:
            json.dump(manifest, fh, indent=2)
            fh.write("\n")
    except OSError as exc:
        print(f"error: cannot write manifest: {exc}", file=sys.stderr)
        return 2

    print(f"packed {len(entries)} file(s); bundle SHA-256 {manifest['bundle_sha256']}")
    print(f"manifest written: {args.manifest}")
    return 0


def cmd_verify(args):
    try:
        with open(args.manifest, "r", encoding="utf-8") as fh:
            manifest = json.load(fh)
    except (OSError, json.JSONDecodeError) as exc:
        print(f"error: cannot read manifest: {exc}", file=sys.stderr)
        return 2

    root = args.root or os.path.dirname(os.path.abspath(args.manifest))
    problems = 0
    recomputed = []
    for e in manifest.get("entries", []):
        shown = e["path"]
        path = shown if os.path.isabs(shown) else os.path.join(root, shown)
        if not os.path.isfile(path):
            print(f"MISSING   {shown}")
            problems += 1
            continue
        digest = sha256_file(path)
        recomputed.append({"path": shown, "sha256": digest})
        if digest != e["sha256"]:
            print(f"MODIFIED  {shown}")
            problems += 1
        else:
            print(f"OK        {shown}")

    expected_bundle = manifest.get("bundle_sha256")
    actual_bundle = bundle_hash(recomputed) if not problems else None
    if expected_bundle and actual_bundle and actual_bundle != expected_bundle:
        print("MODIFIED  <bundle hash mismatch>")
        problems += 1

    if problems:
        print(f"verification FAILED: {problems} problem(s)")
        return 1
    print(f"verification PASSED: {len(recomputed)} file(s), bundle hash matches")
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description="Package evidence files with a SHA-256 manifest, or verify a package.")
    sub = ap.add_subparsers(dest="command", required=True)

    p = sub.add_parser("pack", help="create a manifest for the given files/directories")
    p.add_argument("manifest", help="manifest JSON file to write")
    p.add_argument("paths", nargs="+", help="files or directories to package")
    p.add_argument("--label", default="", help="free-text label stored in the manifest")
    p.add_argument("--absolute", action="store_true", help="store absolute paths in the manifest")
    p.set_defaults(func=cmd_pack)

    v = sub.add_parser("verify", help="verify files against a manifest")
    v.add_argument("manifest", help="manifest JSON file to verify against")
    v.add_argument("--root", default="", help="directory that relative manifest paths resolve against "
                                             "(default: the manifest's own directory)")
    v.set_defaults(func=cmd_verify)

    args = ap.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
