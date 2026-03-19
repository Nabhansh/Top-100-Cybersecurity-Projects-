#!/usr/bin/env python3
"""
Project #11 — File Integrity Monitor
Batch 2: Intrusion Detection & Monitoring
Hashes files (SHA-256), builds a baseline DB, then monitors for
additions, deletions, modifications, and permission changes.
"""

import argparse
import hashlib
import json
import os
import stat
import sys
import time
import signal
from datetime import datetime
from pathlib import Path
from typing import Optional
from concurrent.futures import ThreadPoolExecutor

C = {
    "cyan":   "\033[36m", "green":  "\033[32m", "yellow": "\033[33m",
    "red":    "\033[31m", "bold":   "\033[1m",  "reset":  "\033[0m",
    "dim":    "\033[90m",
}
def c(col, txt): return f"{C.get(col,'')}{txt}{C['reset']}"

DEFAULT_DB   = "fim_baseline.json"
HASH_ALGO    = "sha256"
CHUNK_SIZE   = 65536
MAX_FILE_MB  = 512


# ── Hashing ───────────────────────────────────────────────────────────────────

def hash_file(path: str) -> Optional[str]:
    try:
        size = os.path.getsize(path)
        if size > MAX_FILE_MB * 1024 * 1024:
            return f"SKIP:too_large({size})"
        h = hashlib.sha256()
        with open(path, "rb") as f:
            while chunk := f.read(CHUNK_SIZE):
                h.update(chunk)
        return h.hexdigest()
    except PermissionError:
        return "SKIP:permission_denied"
    except (OSError, IOError) as e:
        return f"SKIP:{e}"


def file_metadata(path: str) -> dict:
    try:
        s = os.stat(path)
        return {
            "size":    s.st_size,
            "mtime":   s.st_mtime,
            "ctime":   s.st_ctime,
            "mode":    oct(stat.S_IMODE(s.st_mode)),
            "uid":     s.st_uid,
            "gid":     s.st_gid,
        }
    except OSError:
        return {}


def scan_directory(directory: str, extensions: Optional[list] = None,
                   exclude: Optional[list] = None, threads: int = 8) -> dict:
    """Return {filepath: {hash, metadata}} for all files under directory."""
    exclude = exclude or []
    all_files = []

    for root, dirs, files in os.walk(directory):
        # Skip excluded dirs
        dirs[:] = [d for d in dirs if not any(
            ex in os.path.join(root, d) for ex in exclude)]
        for fname in files:
            path = os.path.join(root, fname)
            if extensions:
                if not any(fname.endswith(ext) for ext in extensions):
                    continue
            all_files.append(path)

    result = {}

    def process(path):
        h    = hash_file(path)
        meta = file_metadata(path)
        return path, {"hash": h, **meta}

    with ThreadPoolExecutor(max_workers=threads) as ex:
        for path, data in ex.map(process, all_files):
            result[path] = data

    return result


# ── Baseline ──────────────────────────────────────────────────────────────────

def build_baseline(directory: str, db_path: str,
                   extensions: Optional[list], exclude: Optional[list]):
    print(c("cyan", f"\n[*] Scanning {directory} ..."))
    start   = time.time()
    entries = scan_directory(directory, extensions, exclude)
    elapsed = time.time() - start

    baseline = {
        "_meta": {
            "created":   datetime.now().isoformat(),
            "directory": os.path.abspath(directory),
            "files":     len(entries),
            "algo":      HASH_ALGO,
        },
        "files": entries
    }
    with open(db_path, "w") as f:
        json.dump(baseline, f, indent=2)

    print(c("green", f"[+] Baseline built: {len(entries)} files in {elapsed:.1f}s"))
    print(c("dim",   f"    Saved to: {db_path}"))
    return baseline


# ── Comparison ────────────────────────────────────────────────────────────────

def compare(baseline: dict, current: dict) -> dict:
    b_files = baseline.get("files", {})
    c_files = current

    b_set = set(b_files.keys())
    c_set = set(c_files.keys())

    added   = sorted(c_set - b_set)
    deleted = sorted(b_set - c_set)
    changed, perm_changed = [], []

    for path in b_set & c_set:
        b = b_files[path]
        curr = c_files[path]

        b_hash = b.get("hash", "")
        c_hash = curr.get("hash", "")

        if b_hash != c_hash and not b_hash.startswith("SKIP") and not c_hash.startswith("SKIP"):
            changed.append({
                "path":       path,
                "old_hash":   b_hash,
                "new_hash":   c_hash,
                "old_size":   b.get("size", 0),
                "new_size":   curr.get("size", 0),
                "old_mtime":  datetime.fromtimestamp(b.get("mtime", 0)).isoformat() if b.get("mtime") else "",
                "new_mtime":  datetime.fromtimestamp(curr.get("mtime", 0)).isoformat() if curr.get("mtime") else "",
            })
        elif b.get("mode") != curr.get("mode"):
            perm_changed.append({
                "path":     path,
                "old_mode": b.get("mode", ""),
                "new_mode": curr.get("mode", ""),
            })

    return {
        "timestamp":    datetime.now().isoformat(),
        "added":        added,
        "deleted":      deleted,
        "modified":     changed,
        "perm_changed": perm_changed,
    }


# ── Reporting ─────────────────────────────────────────────────────────────────

def print_report(diff: dict, verbose: bool = False):
    added    = diff["added"]
    deleted  = diff["deleted"]
    modified = diff["modified"]
    perm_ch  = diff["perm_changed"]
    total    = len(added) + len(deleted) + len(modified) + len(perm_ch)

    if total == 0:
        print(c("green", "  ✓ No changes detected"))
        return

    if added:
        print(c("yellow", f"\n  [+] {len(added)} file(s) ADDED:"))
        for p in added[:20]:
            print(c("yellow", f"      + {p}"))
        if len(added) > 20:
            print(c("dim", f"      ... and {len(added)-20} more"))

    if deleted:
        print(c("red", f"\n  [-] {len(deleted)} file(s) DELETED:"))
        for p in deleted[:20]:
            print(c("red", f"      - {p}"))
        if len(deleted) > 20:
            print(c("dim", f"      ... and {len(deleted)-20} more"))

    if modified:
        print(c("red", f"\n  [~] {len(modified)} file(s) MODIFIED:"))
        for m in modified[:20]:
            size_delta = m["new_size"] - m["old_size"]
            size_str   = f"  ({'+' if size_delta>=0 else ''}{size_delta} bytes)"
            print(c("red", f"      ~ {m['path']}{size_str}"))
            if verbose:
                print(c("dim", f"        Hash:  {m['old_hash'][:16]}… → {m['new_hash'][:16]}…"))
                print(c("dim", f"        Mtime: {m['old_mtime']} → {m['new_mtime']}"))
        if len(modified) > 20:
            print(c("dim", f"      ... and {len(modified)-20} more"))

    if perm_ch:
        print(c("yellow", f"\n  [p] {len(perm_ch)} file(s) with PERMISSION changes:"))
        for p in perm_ch[:10]:
            print(c("yellow", f"      p {p['path']}  {p['old_mode']} → {p['new_mode']}"))

    severity = "red" if (deleted or modified) else "yellow"
    print(c(severity, f"\n  ⚠  {total} change(s) detected"))


# ── Monitor Mode ──────────────────────────────────────────────────────────────

def monitor(directory: str, db_path: str, interval: int,
            extensions: Optional[list], exclude: Optional[list],
            alert_log: Optional[str], verbose: bool):

    if not os.path.exists(db_path):
        print(c("yellow", f"[!] Baseline not found. Building now..."))
        baseline = build_baseline(directory, db_path, extensions, exclude)
    else:
        with open(db_path) as f:
            baseline = json.load(f)
        meta = baseline.get("_meta", {})
        print(c("dim", f"[*] Loaded baseline: {meta.get('created','?')} ({meta.get('files','?')} files)"))

    print(c("cyan", f"\n[*] Monitoring {directory} every {interval}s. Ctrl+C to stop.\n"))

    stop = [False]
    def on_exit(sig, frame):
        stop[0] = True
    signal.signal(signal.SIGINT, on_exit)

    check_count = 0
    alert_count = 0

    while not stop[0]:
        time.sleep(interval)
        check_count += 1
        ts = datetime.now().strftime("%H:%M:%S")
        print(c("dim", f"[{ts}] Check #{check_count}..."), end=" ", flush=True)

        current  = scan_directory(directory, extensions, exclude)
        diff     = compare(baseline, current)
        n_changes = sum([
            len(diff["added"]), len(diff["deleted"]),
            len(diff["modified"]), len(diff["perm_changed"])
        ])

        if n_changes:
            print(c("red", f"{n_changes} change(s)!"))
            print_report(diff, verbose)
            alert_count += n_changes

            if alert_log:
                with open(alert_log, "a") as f:
                    f.write(json.dumps(diff) + "\n")

            # Update baseline to prevent repeated alerts for same changes
            # (comment out if you want to keep alerting on unchanged modifications)
            baseline["files"].update(current)
            for p in diff["added"]:
                if p in current:
                    baseline["files"][p] = current[p]
            for p in diff["deleted"]:
                baseline["files"].pop(p, None)
        else:
            print(c("green", "clean"))

    print(c("yellow", f"\n[*] Monitor stopped. {check_count} checks, {alert_count} change(s)."))


def main():
    parser = argparse.ArgumentParser(
        description="File Integrity Monitor — Batch 2 Project #11",
        epilog="""
Examples:
  python file_integrity.py --build /etc
  python file_integrity.py --check /etc
  python file_integrity.py --monitor /var/www --interval 30
  python file_integrity.py --build /home/user --ext .py .sh .conf
  python file_integrity.py --check /etc --verbose --output diff.json
        """
    )
    parser.add_argument("--build",   metavar="DIR", help="Build baseline for directory")
    parser.add_argument("--check",   metavar="DIR", help="Compare directory against baseline")
    parser.add_argument("--monitor", metavar="DIR", help="Continuously monitor directory")
    parser.add_argument("--db",      default=DEFAULT_DB, help=f"Baseline DB file [default: {DEFAULT_DB}]")
    parser.add_argument("--interval",type=int, default=60, help="Monitor interval seconds [default: 60]")
    parser.add_argument("--ext",     nargs="+", help="Only watch files with these extensions")
    parser.add_argument("--exclude", nargs="+", default=[], help="Exclude paths containing these strings")
    parser.add_argument("--verbose", action="store_true")
    parser.add_argument("-o", "--output", help="Save diff report to JSON")
    args = parser.parse_args()

    print(c("cyan", """
╔══════════════════════════════════════╗
║      File Integrity Monitor          ║
║  Batch 2 — Intrusion Detection       ║
╚══════════════════════════════════════╝"""))

    if args.build:
        build_baseline(args.build, args.db, args.ext, args.exclude)

    elif args.check:
        if not os.path.exists(args.db):
            print(c("red", f"[!] Baseline not found: {args.db}. Run --build first."))
            sys.exit(1)
        with open(args.db) as f:
            baseline = json.load(f)
        print(c("dim", f"[*] Scanning {args.check}..."))
        current = scan_directory(args.check, args.ext, args.exclude)
        diff    = compare(baseline, current)
        print_report(diff, args.verbose)
        if args.output:
            with open(args.output, "w") as f:
                json.dump(diff, f, indent=2)
            print(c("cyan", f"\n[*] Diff saved to {args.output}"))

    elif args.monitor:
        monitor(args.monitor, args.db, args.interval,
                args.ext, args.exclude, args.output, args.verbose)
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
