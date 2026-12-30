import hashlib
import json
import os
from datetime import datetime

BASELINE_FILE = "baseline.json"
CHUNK_SIZE = 65536  # 64 KB chunks to handle large files safely


def calculate_hashes(file_path):
    """Compute SHA-256 and MD5 hashes for a given file."""
    sha256 = hashlib.sha256()
    md5 = hashlib.md5()

    try:
        with open(file_path, "rb") as f:
            while chunk := f.read(CHUNK_SIZE):
                sha256.update(chunk)
                md5.update(chunk)
        return {
            "sha256": sha256.hexdigest(),
            "md5": md5.hexdigest(),
            "size_bytes": os.path.getsize(file_path),
        }
    except (OSError, PermissionError) as e:
        print(f"[!] Skipped {file_path}: {e}")
        return None


def scan_directory(target_dir):
    """Walk through a directory and hash every file."""
    records = {}
    for root, _, files in os.walk(target_dir):
        for filename in sorted(files):
            full_path = os.path.join(root, filename)
            rel_path = os.path.relpath(full_path, target_dir)

            # Skip the baseline file itself if stored inside the target directory
            if os.path.abspath(full_path) == os.path.abspath(BASELINE_FILE):
                continue

            hashes = calculate_hashes(full_path)
            if hashes:
                records[rel_path] = hashes
    return records


def create_baseline(target_dir):
    """Create and save a cryptographic hash baseline."""
    if not os.path.isdir(target_dir):
        print(f"[!] Error: '{target_dir}' is not a valid directory.")
        return

    print(f"[*] Scanning '{target_dir}'...")
    records = scan_directory(target_dir)

    baseline_data = {
        "created_at": datetime.now().isoformat(timespec="seconds"),
        "target_directory": os.path.abspath(target_dir),
        "total_files": len(records),
        "files": records,
    }

    with open(BASELINE_FILE, "w", encoding="utf-8") as f:
        json.dump(baseline_data, f, indent=4)

    print(f"[+] Baseline created: {BASELINE_FILE} ({len(records)} files hashed).")


def verify_integrity(target_dir):
    """Compare current directory state against the saved baseline."""
    if not os.path.exists(BASELINE_FILE):
        print(f"[!] No baseline found ({BASELINE_FILE}). Run option 1 first.")
        return

    with open(BASELINE_FILE, "r", encoding="utf-8") as f:
        baseline_data = json.load(f)

    old_files = baseline_data["files"]
    current_files = scan_directory(target_dir)

    modified = []
    deleted = []
    added = []
    unchanged = 0

    for rel_path, old_info in old_files.items():
        if rel_path not in current_files:
            deleted.append(rel_path)
        elif current_files[rel_path]["sha256"] != old_info["sha256"]:
            modified.append(
                (rel_path, old_info["sha256"], current_files[rel_path]["sha256"])
            )
        else:
            unchanged += 1

    for rel_path in current_files:
        if rel_path not in old_files:
            added.append(rel_path)

    print("\n=== Forensic Integrity Verification Report ===")
    print(f"Baseline Timestamp : {baseline_data['created_at']}")
    print(f"Target Directory   : {os.path.abspath(target_dir)}")
    print(f"Unchanged Files    : {unchanged}")
    print(f"Modified Files     : {len(modified)}")
    print(f"Deleted Files      : {len(deleted)}")
    print(f"Newly Added Files  : {len(added)}\n")

    if modified:
        print("[!] MODIFIED (Hash Mismatch):")
        for path, old_h, new_h in modified:
            print(f"    - {path}\n      Old SHA-256: {old_h}\n      New SHA-256: {new_h}")

    if deleted:
        print("[!] DELETED:")
        for path in deleted:
            print(f"    - {path}")

    if added:
        print("[+] NEWLY ADDED:")
        for path in added:
            print(f"    - {path}")

    if not (modified or deleted or added):
        print("[OK] Integrity verified. No tampering detected.")


def main():
    print("=== File Integrity & Hash Verification Tool ===")
    print("1. Create Baseline Snapshot")
    print("2. Verify Directory Integrity")
    choice = input("Select an option (1 or 2): ").strip()

    target_dir = input("Enter folder path to scan (press Enter for current folder): ").strip()
    if not target_dir:
        target_dir = "."

    if choice == "1":
        create_baseline(target_dir)
    elif choice == "2":
        verify_integrity(target_dir)
    else:
        print("[!] Invalid choice. Please enter 1 or 2.")


if __name__ == "__main__":
    main()